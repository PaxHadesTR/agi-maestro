"""AGI Maestro — the notification outbox and its two channels (ADR 0015 §6).

Every event the user should hear about is one row of ``notification_outbox`` (migration 28): its ``event``, its
``severity``, a short English ``title`` the program builds, the ``ids`` of the run, job or execution it concerns, and a
``link`` (the report path or the pull request URL). The row never carries code, finding evidence or a secret.

- :func:`notify` writes one row, deduplicated: the same project, event and ids within ten minutes give one row. It
  then enqueues the Engine's ``notify`` job (``dedupe_key = "notify"``), which delivers the pending rows. When the
  Engine is not running the rows wait; MCP, the API and the CLI still show them.
- :func:`deliver_row` delivers one row to each enabled channel and records ``channels_json``, ``attempts``,
  ``last_error`` and ``next_attempt_at``. A channel is ``pending``, ``sent``, ``failed`` or ``skipped``; a missing
  desktop facility is ``skipped`` with the reason, never an error.
- The desktop channel is :func:`agi_maestro.osplatform.desktop_notify`.
- The webhook channel is optional and its address is a secret: it lives in ``secrets.toml`` next to the configuration
  file, readable by the user only, and it is set only by ``agimaestro notify webhook set`` (human-only). The address is
  checked (``https://`` only, no userinfo, no address that is not global, no redirects), the body is JSON in one of
  three formats and carries only the fields of ADR 0015 §6, and the raw address never reaches a log, an error, an
  event or ``last_error``. The POST dials the address the check approved, never a second lookup of the name, and it
  never goes through a proxy. The address is the only thing stored with it: there is no signing secret, because the
  terminal's ``notify webhook set`` has none.

``[notifications]`` in ``config.toml`` turns each channel on or off (``desktop`` on by default, ``webhook`` off), names
the events that are delivered (all of them except the model notices' ``MEASURED`` by default) and sets
``min_severity`` (``info`` by default). A row whose event or severity is filtered out is still written — the outbox is
the record of what happened, and MCP and the API show it — but both channels are ``skipped`` with the reason.

Each row carries its own ``next_attempt_at``: a row that failed waits for its own backoff (1, 5, 30 minutes, then
``failed``) and never holds another row back.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import notification_text, osplatform, paths, redaction
from agi_maestro.db import connect

# --- the events ------------------------------------------------------------------------------------------------------

REPORT_READY = "REPORT_READY"
PR_OPENED = "PR_OPENED"
PR_MERGED = "PR_MERGED"
DELIVERY_FAILED = "DELIVERY_FAILED"
JOB_FAILED = "JOB_FAILED"
JOB_NEEDS_ATTENTION = "JOB_NEEDS_ATTENTION"
QUOTA_PARKED = "QUOTA_PARKED"
TOOL_IMAGE_MISSING = "TOOL_IMAGE_MISSING"
# The per-job budget's refusal (ADR 0015 §8): the scope, the pool, the limit and the usage travel in the payload.
BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"

# The model notices of `model_notices.py` are events of the same outbox.
TABLE_CHANGED = "TABLE_CHANGED"
PROPOSAL_WAITING = "PROPOSAL_WAITING"
NEW_MODELS = "NEW_MODELS"
MODELS_REMOVED = "MODELS_REMOVED"
MEASURED = "MEASURED"
MODEL_WITHDRAWN = "MODEL_WITHDRAWN"

# The GUI's own events (ADR 0018 §1, §3): the password was set, it was reset from the terminal, and the lock engaged
# after five wrong passwords. They are the owner's record of what happened to the GUI's one credential.
GUI_PASSWORD_SET = "GUI_PASSWORD_SET"
GUI_PASSWORD_RESET = "GUI_PASSWORD_RESET"
GUI_LOCKED = "GUI_LOCKED"

# The advisor's permission card that waits for the owner (ADR 0020 §4): the card's turn ended and the action did not
# run, so the owner may still allow it. It is sent once per card, so a webhook carries it off the machine.
PERMISSION_WAITING = "PERMISSION_WAITING"

# The program repaired something by itself (ADR 0025 §1, §6): one information row per upkeep pass that worked, with
# how many things and which rules. The owner sees what was done, and the journal is where it can be undone.
UPKEEP_REPAIRED = "UPKEEP_REPAIRED"

# The program updated itself (ADR 0025 §5): the helper installed a newer version and the new Engine answered, or it
# did not and the previous code is running again. Both are the owner's to hear about, and the version travels in the
# payload so the localized text can name it.
PROGRAM_UPDATED = "PROGRAM_UPDATED"
PROGRAM_UPDATE_FAILED = "PROGRAM_UPDATE_FAILED"

MODEL_NOTICE_EVENTS: tuple[str, ...] = (
    TABLE_CHANGED,
    PROPOSAL_WAITING,
    NEW_MODELS,
    MODELS_REMOVED,
    MEASURED,
    MODEL_WITHDRAWN,
)

EVENTS: tuple[str, ...] = (
    REPORT_READY,
    PR_OPENED,
    PR_MERGED,
    DELIVERY_FAILED,
    JOB_FAILED,
    JOB_NEEDS_ATTENTION,
    QUOTA_PARKED,
    TOOL_IMAGE_MISSING,
    BUDGET_EXHAUSTED,
    GUI_PASSWORD_SET,
    GUI_PASSWORD_RESET,
    GUI_LOCKED,
    PERMISSION_WAITING,
    UPKEEP_REPAIRED,
    PROGRAM_UPDATED,
    PROGRAM_UPDATE_FAILED,
    *MODEL_NOTICE_EVENTS,
)

# The default `[notifications] events`: every event except the model notices' MEASURED, which is routine.
DEFAULT_EVENTS: tuple[str, ...] = tuple(event for event in EVENTS if event != MEASURED)

# --- severities ------------------------------------------------------------------------------------------------------

INFO = "info"
WARNING = "warning"
ERROR = "error"
SEVERITIES: tuple[str, ...] = (INFO, WARNING, ERROR)
SEVERITY_RANK: dict[str, int] = {INFO: 0, WARNING: 1, ERROR: 2}

# --- the channels ----------------------------------------------------------------------------------------------------

CHANNEL_DESKTOP = "desktop"
CHANNEL_WEBHOOK = "webhook"
CHANNELS: tuple[str, ...] = (CHANNEL_DESKTOP, CHANNEL_WEBHOOK)

PENDING = "pending"
SENT = "sent"
FAILED = "failed"
SKIPPED = "skipped"
CHANNEL_STATES: tuple[str, ...] = (PENDING, SENT, FAILED, SKIPPED)

# --- delivery --------------------------------------------------------------------------------------------------------

# The same event and ids within this window give one row.
DEDUPE_WINDOW_SECONDS = 600
# 1 min, 5 min, 30 min, then `failed` (ADR 0015 §6).
MAX_ATTEMPTS = 4
BACKOFF_SECONDS: tuple[int, ...] = (60, 300, 1800)
# How many rows one delivery pass reads, so a backlog is drained in pages instead of one huge query.
DELIVERY_BATCH = 50

# --- the webhook -----------------------------------------------------------------------------------------------------

WEBHOOK_FORMATS: tuple[str, ...] = ("generic", "ntfy", "discord")
DEFAULT_WEBHOOK_FORMAT = "generic"
# The fields a webhook body may carry, in the order a confirmation names them (ADR 0015 §6): never code, finding
# evidence or a secret.
WEBHOOK_FIELDS: tuple[str, ...] = ("event", "severity", "project", "title", "ids", "link", "at")
# The fields each format's encoder really sends: `generic` carries the whole document, `ntfy` a title line, the project,
# the ids and the link (its severity becomes the `Priority` header), and `discord` a `{"content": ...}` line with the
# title, the project, the event and the link. A confirmation names the fields of the format it is setting, not the
# generic body's (ADR 0019 §2.1).
WEBHOOK_FORMAT_FIELDS: dict[str, tuple[str, ...]] = {
    "generic": WEBHOOK_FIELDS,
    "ntfy": ("title", "severity", "project", "ids", "link"),
    "discord": ("title", "project", "event", "link"),
}
WEBHOOK_TIMEOUT_SECONDS = 10
WEBHOOK_BODY_LIMIT = 2048
# The title and the link are capped before the body is built, so the 2 KB cap is met without cutting JSON in half.
WEBHOOK_TITLE_LIMIT = 200
WEBHOOK_LINK_LIMIT = 500
# ntfy's priority header: 3 is the default, 4 high, 5 urgent.
NTFY_PRIORITY: dict[str, str] = {INFO: "3", WARNING: "4", ERROR: "5"}

# The one format of a stored timestamp: UTC, seconds, the same shape as the table's CURRENT_TIMESTAMP.
STAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


# --- settings --------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class NotificationSettings:
    """``[notifications]``: the two channels, the events that are delivered and the minimum severity."""

    desktop: bool = True
    webhook: bool = False
    events: tuple[str, ...] = DEFAULT_EVENTS
    min_severity: str = INFO

    def filter_reason(self, event: str, severity: str) -> str | None:
        """Why this event is not delivered, or ``None`` when it is."""
        if event not in self.events:
            return f"the event {event} is turned off in [notifications] events"
        if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(self.min_severity, 0):
            return f"the severity {severity} is below [notifications] min_severity ({self.min_severity})"
        return None

    def channel_enabled(self, channel: str) -> bool:
        return bool(self.desktop) if channel == CHANNEL_DESKTOP else bool(self.webhook)


def _as_bool(value: Any, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def settings_from_config(config: Mapping[str, Any] | None = None) -> NotificationSettings:
    """``[notifications]`` of ``config.toml``, with the defaults of ADR 0015 §6 for everything it does not set.

    An unknown event name is dropped (a typo must not turn an event on), an empty list means no event is delivered,
    and an unknown ``min_severity`` falls back to ``info``.
    """
    if config is None:
        try:
            config = paths.load_config()
        except Exception:  # noqa: BLE001 - a broken config file must not stop a notification
            config = {}
    node = config.get("notifications") if isinstance(config, Mapping) else None
    if not isinstance(node, Mapping):
        node = {}
    raw_events = node.get("events")
    if isinstance(raw_events, (list, tuple)):
        events = tuple(str(name).strip() for name in raw_events if str(name).strip() in EVENTS)
    else:
        events = DEFAULT_EVENTS
    severity = str(node.get("min_severity") or INFO).strip().lower()
    return NotificationSettings(
        desktop=_as_bool(node.get("desktop"), True),
        webhook=_as_bool(node.get("webhook"), False),
        events=events,
        min_severity=severity if severity in SEVERITIES else INFO,
    )


# --- small helpers ---------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(STAMP_FORMAT)


def _loads(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return default
    return loaded if isinstance(loaded, type(default)) else default


def _dumps(value: Any) -> str:
    """Compact JSON: the delivery query looks for ``"pending"`` in it, so it must have no spaces."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _one_line(value: Any, limit: int = 200) -> str:
    """A short single-line English sentence, scrubbed of secrets: the only text a notification carries.

    The text is one line with no control character and no leading ``-``
    (:func:`agi_maestro.osplatform.notification_text`), so it is safe in a terminal, in a toast and in an argument
    list.
    """
    return redaction.redact_text(osplatform.notification_text(value))[:limit]


def _ids(value: Mapping[str, Any] | None) -> dict[str, str]:
    """The run, job or execution ids of an event, as strings, without the empty ones."""
    out: dict[str, str] = {}
    for key, item in (value or {}).items():
        name = str(key).strip()
        text = str(item).strip() if item is not None else ""
        if name and text:
            out[name] = text
    return out


def row_document(row: Mapping[str, Any]) -> dict[str, Any]:
    """One outbox row as MCP, the API and `notify list` show it: no payload internals, no secret."""
    payload = _loads(row.get("payload"), {})
    channels = _loads(row.get("channels_json"), {})
    event = str(row.get("event") or row.get("event_type") or "")
    return {
        "notification_id": row.get("notification_id"),
        "project_key": row.get("project_key"),
        "event": event,
        "kind": row.get("event_type"),
        "severity": row.get("severity") or INFO,
        "title": payload.get("title"),
        "ids": payload.get("ids") or {},
        "link": payload.get("link"),
        "channels": channels,
        "attempts": int(row.get("attempts") or 0),
        "last_error": row.get("last_error"),
        "next_attempt_at": row.get("next_attempt_at"),
        "status": row.get("status"),
        "new": str(row.get("status") or "") == "PENDING",
        "created_at": row.get("created_at"),
    }


# --- the outbox ------------------------------------------------------------------------------------------------------

def _dedupe_hit(
    conn: sqlite3.Connection, event: str, project_key: str, ids: Mapping[str, str], since: str
) -> Mapping[str, Any] | None:
    """The row this call repeats: the same project, event and ids within the dedupe window, or ``None``.

    ``project_key`` is part of the identity: two projects that fire the same event with the same (or empty) ids are two
    notifications, not one (ADR 0015 §6).
    """
    rows = conn.execute(
        """SELECT * FROM notification_outbox
            WHERE event=? AND project_key=? AND created_at>=?
            ORDER BY notification_id DESC LIMIT 50""",
        (event, project_key, since),
    ).fetchall()
    for row in rows:
        payload = _loads(row["payload"], {})
        if (payload.get("ids") or {}) == dict(ids):
            return row
    return None


def notify(
    db: Path | str,
    *,
    event: str,
    project_key: str,
    severity: str = INFO,
    title: str,
    ids: Mapping[str, Any] | None = None,
    link: str | None = None,
    payload: Mapping[str, Any] | None = None,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Write one outbox row for an event, and enqueue the ``notify`` job that delivers it (ADR 0015 §6).

    ``title`` is a short English sentence the program builds, never repository text; ``ids`` holds the run, job or
    execution ids and ``link`` is the report path or the pull request URL. The row never carries code, finding evidence
    or a secret: the title and the link are scrubbed, and the ids are the program's own identifiers.

    The same project, event and ids within ten minutes give one row (the earlier one is returned with
    ``"deduplicated": True``). A row whose event or severity ``[notifications]`` filters out is still written, with
    both channels ``skipped`` and the reason, so the outbox stays the record of what happened.

    ``payload`` is the extra data a model notice carries (the models, the changes, the command to run); it is stored
    next to the title, the ids and the link, so ``model_notices.recent_notices`` keeps answering what it always did.

    A notification never breaks the work that raised it: a database that cannot be written returns ``None``.
    """
    if event not in EVENTS:
        raise ValueError(f"unknown notification event {event!r}")
    if severity not in SEVERITIES:
        raise ValueError(f"unknown notification severity {severity!r}")
    settings = settings_from_config(config)
    at = (now or _utcnow()).astimezone(timezone.utc)
    created_at = _stamp(at)
    since = _stamp(at - timedelta(seconds=DEDUPE_WINDOW_SECONDS))
    identifier = _ids(ids)
    document_payload: dict[str, Any] = {
        "title": _one_line(title),
        "ids": identifier,
        "link": _one_line(link, 500) or None,
    }
    for key, value in (payload or {}).items():
        name = str(key)
        if name not in document_payload:
            document_payload[name] = value
    reason = settings.filter_reason(event, severity)
    channels: dict[str, dict[str, Any]] = {}
    for channel in CHANNELS:
        if reason is not None:
            channels[channel] = {"state": SKIPPED, "reason": reason}
        elif not settings.channel_enabled(channel):
            channels[channel] = {"state": SKIPPED, "reason": f"the {channel} channel is off in [notifications]"}
        else:
            channels[channel] = {"state": PENDING, "reason": None}
    if not Path(db).is_file():
        return None
    document: dict[str, Any] | None = None
    written = False
    try:
        with closing(connect(Path(db))) as conn:
            # The dedupe check and the insert are one write transaction: two writers cannot both miss the other's row
            # and insert the same notification twice (ADR 0005, ADR 0015 §6).
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = _dedupe_hit(conn, event, str(project_key), identifier, since)
                if existing is not None:
                    document = row_document(dict(existing))
                    document["deduplicated"] = True
                else:
                    cursor = conn.execute(
                        """INSERT INTO notification_outbox(
                               project_key, event_type, payload, status, created_at, severity, event, channels_json,
                               attempts, last_error)
                           VALUES(?, ?, ?, 'PENDING', ?, ?, ?, ?, 0, NULL)""",
                        (
                            str(project_key),
                            event,
                            _dumps(document_payload),
                            created_at,
                            severity,
                            event,
                            _dumps(channels),
                        ),
                    )
                    row = conn.execute(
                        "SELECT * FROM notification_outbox WHERE notification_id=?", (cursor.lastrowid,)
                    ).fetchone()
                    document = row_document(dict(row)) if row is not None else None
                    if document is not None:
                        document["deduplicated"] = False
                    written = document is not None
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
    except (sqlite3.Error, OSError):
        # The outbox is a record, never a reason to fail an audit, a delivery or a job.
        return None
    if document is not None and (
        written
        or any(str(state.get("state")) == PENDING for state in (document.get("channels") or {}).values())
    ):
        # After each row, one delivery job (deduplicated by its key); a repeated row still gets one when it waits.
        _enqueue_delivery(db)
    return document


def _enqueue_delivery(db: Path | str) -> None:
    """Enqueue the Engine's ``notify`` job, and pull a parked one to now.

    A new row must never wait behind another row's backoff: when the active ``notify`` job is ``WAITING``, its
    ``not_before`` is reset to now, so the job wakes and delivers the new row at once (ADR 0015 §6). A queue that
    cannot be written leaves the rows waiting.
    """
    try:
        from agi_maestro.engine import jobs

        job = jobs.enqueue(db, "notify", dedupe_key="notify")
        if str(job.get("state")) == jobs.WAITING:
            jobs.wake(db, str(job.get("job_id") or ""))
    except Exception:  # noqa: BLE001 - the rows wait for the next notify call or the next Engine start
        return


def pending_rows(
    db: Path | str, *, limit: int = DELIVERY_BATCH, now: datetime | None = None, after: int = 0
) -> list[dict[str, Any]]:
    """The rows that are due and still have a pending channel, oldest first: what one delivery pass handles.

    A row whose ``next_attempt_at`` is in the future is not due: it waits for its own backoff, and never makes another
    row wait for it (ADR 0015 §6). ``after`` is the id the page starts after, so a pass that keeps going walks the
    outbox once instead of reading the same rows again.
    """
    at = _stamp((now or _utcnow()).astimezone(timezone.utc))
    try:
        with closing(connect(Path(db))) as conn:
            rows = conn.execute(
                """SELECT * FROM notification_outbox
                    WHERE channels_json LIKE '%"pending"%' AND attempts < ?
                      AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
                      AND notification_id > ?
                    ORDER BY notification_id ASC LIMIT ?""",
                (MAX_ATTEMPTS, at, max(0, int(after)), max(1, int(limit))),
            ).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [dict(row) for row in rows]


def pending_schedule(db: Path | str) -> tuple[bool, str | None]:
    """Whether a row still has a pending channel, and the earliest time one of them is due again.

    ``(False, None)`` means nothing is left to deliver. ``(True, None)`` means a row is pending with no
    ``next_attempt_at``: it is due now, and the caller must not park on it. SQLite's ``MIN`` ignores ``NULL``, so a
    new row that is due now would otherwise hide behind an older row's backoff; the ``due_now`` count says how many
    such rows there are, and any one of them answers ``None``.
    """
    try:
        with closing(connect(Path(db))) as conn:
            row = conn.execute(
                """SELECT COUNT(*) AS waiting, MIN(next_attempt_at) AS next,
                          SUM(CASE WHEN next_attempt_at IS NULL THEN 1 ELSE 0 END) AS due_now
                    FROM notification_outbox
                    WHERE channels_json LIKE '%"pending"%' AND attempts < ?""",
                (MAX_ATTEMPTS,),
            ).fetchone()
    except (sqlite3.Error, OSError):
        return False, None
    if row is None or not int(row["waiting"] or 0):
        return False, None
    if int(row["due_now"] or 0):
        return True, None
    value = row["next"]
    return True, (str(value) if value else None)


def recent_rows(db: Path | str | None, *, limit: int = 20) -> list[dict[str, Any]]:
    """The recent outbox rows, newest first, with their channel states (a read never changes one)."""
    if db is None or not Path(db).is_file():
        return []
    try:
        with closing(connect(Path(db))) as conn:
            rows = conn.execute(
                "SELECT * FROM notification_outbox ORDER BY notification_id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [row_document(dict(row)) for row in rows]


def get_row(db: Path | str, notification_id: int) -> dict[str, Any] | None:
    """One outbox row, or ``None``."""
    try:
        with closing(connect(Path(db))) as conn:
            row = conn.execute(
                "SELECT * FROM notification_outbox WHERE notification_id=?", (int(notification_id),)
            ).fetchone()
    except (sqlite3.Error, OSError):
        return None
    return row_document(dict(row)) if row is not None else None


# --- delivery --------------------------------------------------------------------------------------------------------

def _desktop_body(document: Mapping[str, Any], *, language: Any = None) -> str:
    """The desktop notification's body: the project, the ids and the link, all of them the program's own data.

    The project's label is the one language the delivery is written in (ADR 0008); the ids and the link are the
    program's own identifiers and are never translated.
    """
    parts = [notification_text.project_line(document.get("project_key") or "unknown", language=language)]
    ids = document.get("ids") or {}
    if ids:
        parts.append(", ".join(f"{key}={value}" for key, value in sorted(ids.items())))
    if document.get("link"):
        parts.append(str(document["link"]))
    return " | ".join(parts)


def _row_params(row: Mapping[str, Any], document: Mapping[str, Any]) -> dict[str, Any]:
    """The values a title's placeholders are filled with: the row's own params (ADR 0008).

    ``project`` is the row's project key, and every extra field a notice or an event stored next to its title
    (``kind``, ``pool``, ``tool_name``, ...) is a param of its own. A list is joined the way a sentence reads it, and
    the title is never a template a caller has to build.
    """
    params: dict[str, Any] = {
        "project": document.get("project_key") or "unknown",
        "event": document.get("event"),
        "title": document.get("title"),
    }
    for key, value in _loads(row.get("payload"), {}).items():
        name = str(key)
        if name in params:
            continue
        if isinstance(value, (list, tuple)):
            params[name] = ", ".join(str(item) for item in value)
        elif isinstance(value, Mapping):
            continue
        else:
            params[name] = value
    return params


def _delivery_text(
    row: Mapping[str, Any], document: Mapping[str, Any], *, language: str
) -> tuple[dict[str, Any], str]:
    """One row's title and body in the owner's language, and the document a channel sends (ADR 0008).

    The stored English title stays the row's own text — the API, the MCP tool and ``notify list`` answer it — and it is
    also what an English delivery says: the row already carries the program's own sentence, so nothing has to be
    rebuilt for the language the program writes it in. Every other language takes the catalogue's row for the event,
    keyed by that event and formatted with the row's params. Both are scrubbed and made one line exactly as the stored
    title was, so a localized text carries no more than the English one did.
    """
    fallback = str(document.get("title") or "AGI Maestro")
    if notification_text.normalize_language(language) == notification_text.DEFAULT_LANGUAGE:
        translated = fallback
    else:
        translated = notification_text.title(
            document.get("event"), _row_params(row, document), language=language, fallback=fallback
        )
    body = _one_line(_desktop_body(document, language=language), 1000)
    return {**document, "title": _one_line(translated)}, body


def _channel_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """One channel's outcome as ``channels_json`` stores it: the state and a scrubbed reason."""
    state = str(result.get("status") or FAILED)
    if state not in (SENT, SKIPPED, FAILED):
        state = FAILED
    reason = result.get("reason")
    return {"state": state, "reason": redaction.redact_text(str(reason))[:400] if reason else None}


def deliver_row(
    db: Path | str,
    row: Mapping[str, Any],
    *,
    settings: NotificationSettings | None = None,
    desktop: Callable[..., dict[str, Any]] | None = None,
    webhook: Callable[..., dict[str, Any]] | None = None,
    now: datetime | None = None,
    language: str | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Deliver one row to each pending channel, record the outcome, and say when to try again.

    Returns ``(document, next_attempt_at)``: ``next_attempt_at`` is set only while a channel is still ``pending``
    after a failure, and it is the backoff of the row's attempt count (1 min, 5 min, 30 min). After the fourth failed
    attempt the channel is ``failed`` and nothing is retried. The stamp is written to the row's own
    ``next_attempt_at``, so this row's backoff never delays another row (ADR 0015 §6).

    ``desktop`` and ``webhook`` are the seams a test fakes; the defaults are the real channels. ``language`` is the
    one the two channels write in (ADR 0008), read from the owner's own answer when it is ``None``; the row keeps the
    program's English title either way.
    """
    settings = settings or settings_from_config()
    at = (now or _utcnow()).astimezone(timezone.utc)
    document = row_document(row)
    # The two channels that speak to the owner deliver in the owner's language (ADR 0008); the row itself keeps the
    # program's English title, and so does every answer this function returns.
    spoken_language = notification_text.normalize_language(language) or notification_text.language()
    spoken, body = _delivery_text(row, document, language=spoken_language)
    channels = dict(document.get("channels") or {})
    attempts = int(document.get("attempts") or 0) + 1
    last_error: str | None = None
    retry_at: str | None = None
    for channel in CHANNELS:
        state = dict(channels.get(channel) or {"state": SKIPPED, "reason": "the channel was never enabled"})
        if state.get("state") != PENDING:
            continue
        if not settings.channel_enabled(channel):
            channels[channel] = {"state": SKIPPED, "reason": f"the {channel} channel is off in [notifications]"}
            continue
        if channel == CHANNEL_DESKTOP:
            try:
                result = (desktop or osplatform.desktop_notify)(
                    str(spoken.get("title") or "AGI Maestro"), body
                )
            except Exception as exc:  # noqa: BLE001 - a channel that raises is a failed channel, never a lost row
                result = {"status": FAILED, "reason": f"{type(exc).__name__}: {exc}"}
        else:
            try:
                result = _deliver_webhook(spoken, webhook)
            except Exception as exc:  # noqa: BLE001 - the reason names the type only, never the address
                result = {"status": FAILED, "reason": f"the webhook request failed ({type(exc).__name__})"}
        outcome = _channel_result(result)
        if outcome["state"] == FAILED:
            last_error = outcome["reason"] or "the channel failed"
            if attempts >= MAX_ATTEMPTS:
                outcome = {"state": FAILED, "reason": f"{last_error} (after {attempts} attempts)"}
            else:
                # Still pending: the row is retried at the backoff, and the reason says why the last try failed.
                retry_at = _stamp(at + timedelta(seconds=BACKOFF_SECONDS[attempts - 1]))
                outcome = {"state": PENDING, "reason": last_error}
        channels[channel] = outcome
    try:
        with closing(connect(Path(db))) as conn:
            conn.execute(
                """UPDATE notification_outbox
                      SET channels_json=?, attempts=?, last_error=?, next_attempt_at=?
                    WHERE notification_id=?""",
                (
                    _dumps(channels),
                    attempts,
                    redaction.redact_text(last_error)[:400] if last_error else None,
                    retry_at,
                    int(document["notification_id"]),
                ),
            )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM notification_outbox WHERE notification_id=?",
                (int(document["notification_id"]),),
            ).fetchone()
    except (sqlite3.Error, OSError):
        return document, retry_at
    return (row_document(dict(updated)) if updated is not None else document), retry_at


def _host_of(url: str) -> str:
    """The host of an address, for a reason that may name it and never the address itself."""
    try:
        return urllib.parse.urlsplit(str(url or "")).hostname or ""
    except ValueError:
        return ""


def webhook_origin(url: str) -> str:
    """A webhook address as an answer or a confirmation may name it: its scheme and host only (ADR 0019 §2.4).

    ``https://hooks.example.com`` and nothing else: never the path or the query, which is what leaves the machine's
    control and what the owner confirms.
    """
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not host:
        return ""
    return f"{parts.scheme}://{host}"


def webhook_plan(
    url: str, fmt: str = DEFAULT_WEBHOOK_FORMAT, *, config: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """What setting this webhook sends off the machine, as a confirmation names it (ADR 0019 §2.1, §2.4).

    The address is identified by its scheme and host only: its path and its query are never part of the answer. The
    plan names the events ``[notifications]`` delivers, the fields the chosen format's body carries, the format and the
    file the address is written to. The address is validated first, so a refused one writes nothing and its message
    never repeats it.
    """
    target = validate_webhook_url(url)
    chosen = str(fmt or DEFAULT_WEBHOOK_FORMAT).strip().lower()
    if chosen not in WEBHOOK_FORMATS:
        raise ValueError(f"unknown webhook format {fmt!r}; one of {', '.join(WEBHOOK_FORMATS)}")
    settings = settings_from_config(config)
    return {
        "origin": webhook_origin(target),
        "format": chosen,
        "events": list(settings.events),
        "fields": list(WEBHOOK_FORMAT_FIELDS[chosen]),
        "path": str(webhook_secret_path()),
    }


def _deliver_webhook(
    document: Mapping[str, Any], webhook: Callable[..., dict[str, Any]] | None
) -> dict[str, Any]:
    """Send one row to the webhook, or report why it cannot be sent (never with the address in the reason).

    A sender that raises is a failed channel whose reason names the exception's type and the host, never ``str(exc)``:
    an exception's message may quote the address, and the address is a secret (ADR 0015 §6).
    """
    secret = read_webhook()
    if secret is None:
        return {"status": SKIPPED, "reason": "no webhook is set (agimaestro notify webhook set)"}
    sender = webhook or send_webhook
    try:
        return sender(secret["url"], fmt=secret["format"], document=document)
    except Exception as exc:  # noqa: BLE001 - a channel that raises is a failed channel, never a lost row
        return {
            "status": FAILED,
            "reason": f"the webhook request to {_host_of(secret['url'])} failed ({type(exc).__name__})",
        }


# --- the webhook's address -------------------------------------------------------------------------------------------

def mask_url(url: str) -> str:
    """The address as `notify webhook show` prints it: the scheme, the host and the last four characters."""
    text = str(url or "")
    parts = urllib.parse.urlsplit(text)
    host = parts.netloc or parts.hostname or ""
    tail = text[-4:] if len(text) >= 4 else ""
    return f"{parts.scheme}://{host}/...{tail}" if host else f"...{tail}"


def validate_webhook_url(url: str) -> str:
    """Check the address's shape and return it; the message never repeats the address (ADR 0015 §6).

    Only ``https://`` is accepted, and the address may carry no user name or password. The host's addresses are
    checked at send time (:func:`send_webhook`), because a name may resolve differently later.
    """
    text = str(url or "").strip()
    if not text:
        raise ValueError("the webhook address is empty")
    parts = urllib.parse.urlsplit(text)
    if parts.scheme.lower() != "https":
        raise ValueError("the webhook address must start with https://")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("the webhook address must not carry a user name or a password")
    if not parts.hostname:
        raise ValueError("the webhook address has no host")
    try:
        parts.port
    except ValueError:
        raise ValueError("the webhook address has an invalid port") from None
    if any(character.isspace() for character in text):
        raise ValueError("the webhook address must not contain whitespace")
    return text


def _forbidden_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether an address is one a webhook must never reach: anything that is not a global unicast address.

    ``is_global`` is the check that matters: it is ``False`` for loopback, link-local, private, reserved, multicast,
    unspecified and the ranges that are none of those but still not public (RFC 6598's ``100.64.0.0/10``, which
    Tailscale and internal overlays use). The explicit properties stay as a second line of defence, because
    ``is_global``'s exact meaning has changed between Python versions. An IPv4-mapped IPv6 address is unwrapped first,
    so ``::ffff:127.0.0.1`` is judged as the IPv4 address it is (ADR 0015 §6).
    """
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_private
    )


def resolve_addresses(
    host: str, port: int, *, resolver: Callable[..., Any] | None = None
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every address a host resolves to, as ``ipaddress`` objects (the DNS seam a test fakes)."""
    lookup = resolver or socket.getaddrinfo
    infos = lookup(host, port, type=socket.SOCK_STREAM)
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        try:
            addresses.append(ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0]))
        except ValueError:
            continue
    return addresses


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the answer is the 3xx itself (ADR 0015 §6)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection that dials one validated address, while TLS still verifies the host name.

    ``http.client.HTTPSConnection`` resolves the host name again when it connects, which is the DNS rebinding window:
    the address that was checked and the address that is dialled could differ. This subclass dials the address it is
    given, and keeps ``server_hostname`` at the host name, so SNI and the certificate check are still the host's
    (ADR 0015 §6). The ``Host`` header is the host's too, because ``self.host`` is the name, never the address.
    """

    def __init__(
        self,
        host: str,
        *,
        address: str,
        port: int | None = None,
        timeout: float = WEBHOOK_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context or ssl.create_default_context())
        self._address = str(address)

    def connect(self) -> None:
        """Connect to the validated address, then wrap the socket for the host name."""
        self.sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """An ``HTTPSHandler`` whose connection dials one validated address, so no second lookup happens."""

    def __init__(self, address: str, *, context: ssl.SSLContext | None = None) -> None:
        super().__init__(context=context)
        self._address = str(address)

    def https_open(self, req: Any) -> Any:
        return self.do_open(self._connection, req, context=self._context)

    def _connection(self, host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
        return _PinnedHTTPSConnection(host, address=self._address, **kwargs)


def _opener(address: str) -> Any:
    """An opener that dials ``address``, never a proxy and never a redirect (ADR 0015 §6).

    ``ProxyHandler({})`` is what turns proxies off: without it ``build_opener`` installs the environment's and the
    system's proxies, and the proxy would resolve the name and receive the secret address and the body.
    """
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        _PinnedHTTPSHandler(address),
    )


def _header_text(value: str) -> str:
    """A header value HTTP can carry: ASCII as it is, anything else as RFC 2047 UTF-8 (ntfy's ``Title``)."""
    text = str(value or "")
    try:
        text.encode("latin-1")
        return text
    except UnicodeEncodeError:
        encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return f"=?UTF-8?B?{encoded}?="


def webhook_document(document: Mapping[str, Any]) -> dict[str, Any]:
    """The fields a webhook body may carry, and nothing else (ADR 0015 §6)."""
    return {
        "event": document.get("event"),
        "severity": document.get("severity") or INFO,
        "project": document.get("project_key"),
        "title": str(document.get("title") or "")[:WEBHOOK_TITLE_LIMIT],
        "ids": dict(document.get("ids") or {}),
        "link": (str(document["link"])[:WEBHOOK_LINK_LIMIT] if document.get("link") else None),
        "at": document.get("created_at"),
    }


def _encode_body(fields: Mapping[str, Any], fmt: str) -> tuple[bytes, dict[str, str]]:
    """One format's body and headers: ``generic`` JSON, ``ntfy`` plain text, ``discord`` ``{"content": ...}``."""
    if fmt == "ntfy":
        lines = [str(fields.get("title") or "")]
        detail = [f"project: {fields.get('project')}"]
        if fields.get("ids"):
            detail.append(", ".join(f"{key}={value}" for key, value in sorted(fields["ids"].items())))
        if fields.get("link"):
            detail.append(str(fields["link"]))
        lines.append(" | ".join(detail))
        body = "\n".join(line for line in lines if line).encode("utf-8")
        headers = {
            "Title": _header_text(str(fields.get("title") or "AGI Maestro")),
            "Priority": NTFY_PRIORITY.get(str(fields.get("severity") or INFO), "3"),
            "Content-Type": "text/plain; charset=utf-8",
        }
        return body, headers
    if fmt == "discord":
        content = str(fields.get("title") or "")
        detail = [f"project: {fields.get('project')}", f"event: {fields.get('event')}"]
        if fields.get("link"):
            detail.append(str(fields["link"]))
        content = f"{content}\n" + " | ".join(detail)
        return json.dumps({"content": content}, ensure_ascii=False).encode("utf-8"), {
            "Content-Type": "application/json"
        }
    return json.dumps(dict(fields), ensure_ascii=False, sort_keys=True).encode("utf-8"), {
        "Content-Type": "application/json"
    }


def _trim_ids(ids: Mapping[str, Any], keep: int, value_limit: int) -> dict[str, str]:
    """The first ``keep`` ids, sorted by name, each value cut to ``value_limit`` characters."""
    named = {str(name): str(value) for name, value in ids.items()}
    return {name: named[name][: max(0, int(value_limit))] for name in sorted(named)[: max(0, int(keep))]}


def webhook_body(document: Mapping[str, Any], fmt: str = DEFAULT_WEBHOOK_FORMAT) -> tuple[bytes, dict[str, str]]:
    """The body and headers of one webhook POST, capped at 2 KB (ADR 0015 §6).

    The title is shortened first, the link dropped second and the ids trimmed third, so the cap is met without ever
    cutting the encoded body in half: a sliced JSON body is not JSON any more, and a sliced UTF-8 sequence is not text.
    """
    chosen = fmt if fmt in WEBHOOK_FORMATS else DEFAULT_WEBHOOK_FORMAT
    fields = webhook_document(document)
    ids = dict(fields.get("ids") or {})
    for keep_link in (True, False):
        for title_limit in (WEBHOOK_TITLE_LIMIT, 120, 80, 40, 20, 0):
            candidate = dict(fields)
            candidate["title"] = str(fields.get("title") or "")[:title_limit]
            if not keep_link:
                candidate["link"] = None
            body, headers = _encode_body(candidate, chosen)
            if len(body) <= WEBHOOK_BODY_LIMIT:
                return body, headers
    # The ids are the last unbounded field (a model notice joins many slugs into one value): shorten them, then drop
    # them, so the body stays valid JSON within the cap.
    for keep, value_limit in ((len(ids), 200), (8, 120), (4, 80), (2, 40), (1, 20), (0, 0)):
        candidate = {**fields, "title": "", "link": None, "ids": _trim_ids(ids, keep, value_limit)}
        body, headers = _encode_body(candidate, chosen)
        if len(body) <= WEBHOOK_BODY_LIMIT:
            return body, headers
    # Nothing is left but the program's own short fields, cut to a size that always fits.
    smallest = {
        **fields,
        "title": "",
        "link": None,
        "ids": {},
        "event": str(fields.get("event") or "")[:64],
        "project": str(fields.get("project") or "")[:64],
    }
    return _encode_body(smallest, chosen)


def send_webhook(
    url: str,
    *,
    fmt: str = DEFAULT_WEBHOOK_FORMAT,
    document: Mapping[str, Any],
    opener: Any = None,
    resolver: Callable[..., Any] | None = None,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """POST one notification to the webhook, and report what happened (ADR 0015 §6).

    The address is checked again here: ``https://`` only, no userinfo, and every address its host resolves to must be
    global. The POST then dials the first of those addresses — the one the check approved — while TLS verifies the
    host name, so a name that resolves differently a moment later cannot redirect the request to a local address. No
    proxy is used, a redirect is never followed, the timeout is 10 s and the body is capped at 2 KB. No reason this
    returns ever contains the address: it names the host at most, and the caller scrubs it again.
    """
    try:
        target = validate_webhook_url(url)
    except ValueError as exc:
        return {"status": FAILED, "reason": str(exc)}
    parts = urllib.parse.urlsplit(target)
    host = parts.hostname or ""
    port = parts.port or 443
    try:
        addresses = resolve_addresses(host, port, resolver=resolver)
    except (OSError, UnicodeError) as exc:
        return {"status": FAILED, "reason": f"the webhook host {host} did not resolve ({type(exc).__name__})"}
    if not addresses:
        return {"status": FAILED, "reason": f"the webhook host {host} resolved to no address"}
    forbidden = [address for address in addresses if _forbidden_address(address)]
    if forbidden:
        return {
            "status": FAILED,
            "reason": f"the webhook host {host} resolves to an address that is not global",
        }
    chosen = addresses[0]
    body, headers = webhook_body(document, fmt)
    request = urllib.request.Request(target, data=body, headers=headers, method="POST")
    # The Host header names the host, never the address the connection dials.
    request.add_unredirected_header("Host", parts.netloc)
    open_url = opener.open if opener is not None else _opener(str(chosen)).open
    try:
        with open_url(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or getattr(response, "code", 0) or 0)
            response.read(256)
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        if 300 <= code < 400:
            return {"status": FAILED, "reason": f"the webhook answered {code}; redirects are not followed"}
        return {"status": FAILED, "reason": f"the webhook answered {code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", None) or exc
        return {"status": FAILED, "reason": f"the webhook request to {host} failed ({type(reason).__name__})"}
    except (http.client.HTTPException, ValueError) as exc:
        # `InvalidURL`, `BadStatusLine`, `IncompleteRead` and a bad port are not `OSError`s: they are caught here, and
        # only their type is reported, because their message may quote the address (ADR 0015 §6).
        return {"status": FAILED, "reason": f"the webhook request to {host} failed ({type(exc).__name__})"}
    if status and not 200 <= status < 300:
        return {"status": FAILED, "reason": f"the webhook answered {status}"}
    return {"status": SENT, "reason": None}


# --- the secret file -------------------------------------------------------------------------------------------------

def webhook_secret_path() -> Path:
    """``secrets.toml`` next to the configuration file (ADR 0015 §10b)."""
    return paths.secrets_path()


def read_webhook(*, path: Path | None = None) -> dict[str, Any] | None:
    """The stored webhook (``url`` and ``format``), or ``None`` when none is set or the file is unreadable."""
    target = Path(path) if path is not None else webhook_secret_path()
    try:
        raw = target.read_bytes()
    except (FileNotFoundError, OSError):
        return None
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    node = data.get("notifications") if isinstance(data, Mapping) else None
    if not isinstance(node, Mapping):
        return None
    url = str(node.get("webhook_url") or "").strip()
    if not url:
        return None
    fmt = str(node.get("webhook_format") or DEFAULT_WEBHOOK_FORMAT).strip().lower()
    return {"url": url, "format": fmt if fmt in WEBHOOK_FORMATS else DEFAULT_WEBHOOK_FORMAT}


def _toml_string(value: str) -> str:
    """A TOML basic string: the address is written as data, never as TOML syntax."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{escaped}"'


def write_webhook(
    url: str,
    fmt: str = DEFAULT_WEBHOOK_FORMAT,
    *,
    path: Path | None = None,
) -> dict[str, Any]:
    """Store the webhook in ``secrets.toml``, readable by the user only, and return its masked document.

    The address is validated first (``https://`` only, no userinfo), so a refused address writes nothing. The address
    and its format are the whole file: the terminal's ``notify webhook set`` takes no secret, so neither does this.
    """
    target = validate_webhook_url(url)
    chosen = str(fmt or DEFAULT_WEBHOOK_FORMAT).strip().lower()
    if chosen not in WEBHOOK_FORMATS:
        raise ValueError(f"unknown webhook format {fmt!r}; one of {', '.join(WEBHOOK_FORMATS)}")
    destination = Path(path) if path is not None else webhook_secret_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# AGI Maestro secrets. Readable by the user only; never commit this file.",
        "# The notification webhook's address is a secret (ADR 0015 §6).",
        "[notifications]",
        f"webhook_url = {_toml_string(target)}",
        f"webhook_format = {_toml_string(chosen)}",
    ]
    text = "\n".join([*lines, ""])
    # The file is restricted before the address is written, exactly as `engine-token` is: the secret never sits in a
    # file another account can read, not even for the moment between the write and the chmod.
    tmp = destination.with_name(f"{destination.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            restricted = osplatform.restrict_to_user(tmp)
            handle.write(text)
        os.replace(tmp, destination)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return {
        "path": str(destination),
        "masked": mask_url(target),
        "format": chosen,
        "restricted": restricted,
    }


def remove_webhook(*, path: Path | None = None) -> bool:
    """Delete ``secrets.toml``; returns whether it existed. The file holds only the webhook today."""
    target = Path(path) if path is not None else webhook_secret_path()
    try:
        target.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def remove_webhook_document(*, path: Path | None = None) -> dict[str, Any]:
    """Remove the stored webhook and answer the document `notify webhook remove` prints (ADR 0019 §2.1).

    The one function the command and the GUI's ``notify.webhook_remove`` family share: the file holds the address, so
    removing it removes the webhook, and the answer names the file and whether there was one.
    """
    target = Path(path) if path is not None else webhook_secret_path()
    return {"removed": remove_webhook(path=target), "path": str(target)}


# --- the test notification -------------------------------------------------------------------------------------------

def send_test(channel: str, *, desktop: Callable[..., dict[str, Any]] | None = None,
              webhook: Callable[..., dict[str, Any]] | None = None,
              language: str | None = None) -> dict[str, Any]:
    """``agimaestro notify test``: one notification through the same path a real event takes.

    It writes no outbox row: a test is not an event, and the event list stays closed. Its title and body are the
    ``TEST`` row of the catalogue, in the language the channels deliver in (ADR 0008).
    """
    name = str(channel or "").strip().lower()
    if name not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}; one of {', '.join(CHANNELS)}")
    spoken = notification_text.normalize_language(language) or notification_text.language()
    document = {
        "notification_id": None,
        "project_key": "_test",
        "event": "TEST",
        "severity": INFO,
        "title": notification_text.title("TEST", {}, language=spoken, fallback="AGI Maestro test notification"),
        "ids": {},
        "link": None,
        "created_at": _stamp(_utcnow()),
    }
    if name == CHANNEL_DESKTOP:
        result = (desktop or osplatform.desktop_notify)(
            document["title"], notification_text.test_body(language=spoken)
        )
    else:
        result = _deliver_webhook(document, webhook)
    return {"channel": name, **dict(result)}


def send_test_document(
    channel: str | None = None,
    *,
    config: Mapping[str, Any] | None = None,
    desktop: Callable[..., dict[str, Any]] | None = None,
    webhook: Callable[..., dict[str, Any]] | None = None,
    language: str | None = None,
) -> dict[str, Any]:
    """`agimaestro notify test`: one test through every channel ``[notifications]`` enables, or through one.

    The answer is the command's own document — ``{"channels": [{"channel", "status", "reason"?}]}`` — and a channel
    that is not enabled is never tried. ``ValueError`` when no channel is enabled, which is the command's own refusal.
    The one function the command and the GUI's ``notify.test`` operation share (ADR 0019 §2.1).
    """
    settings = settings_from_config(config)
    channels = (
        [str(channel)]
        if channel
        else [name for name in CHANNELS if settings.channel_enabled(name)]
    )
    if not channels:
        raise ValueError(
            "No notification channel is enabled; set [notifications] desktop or webhook in config.toml."
        )
    return {
        "channels": [
            send_test(name, desktop=desktop, webhook=webhook, language=language) for name in channels
        ]
    }
