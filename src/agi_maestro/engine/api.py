"""The Engine's local HTTP API (ADR 0015 §5).

A standard-library ``ThreadingHTTPServer`` in a thread of the Engine process. It binds to ``127.0.0.1`` on port 0 and
the real port goes into ``engine.json`` (``api_port``); ``[engine] api = false`` turns it off and ``api_port`` is then
null.

- **The token.** ``engine-token`` in the data directory, ``agm_engine_`` followed by 32 random bytes in URL-safe
  base64, readable by the user only. It is created at the Engine's start when it is missing, and the running Engine
  reads the file again on every request, so `engine rotate-token` applies at once. ``redaction.py`` scrubs the
  ``agm_engine_`` prefix.
- **Authentication.** Only ``Authorization: Bearer <token>``, compared with ``hmac.compare_digest``. A token in the
  query string is refused (401), SSE included: the GUI streams with ``fetch``, not ``EventSource``. A missing or wrong
  token is 401 with ``WWW-Authenticate: Bearer``. The token is checked before a POST body is read, and an event
  stream re-reads the file on every poll: a rotation or a deletion ends it at once.
- **Hardening, before authentication.** The request target must be origin-form (a path starting with a single ``/``),
  else 400; exactly one ``Host`` header is required, else 400; a ``Host`` that is not ``127.0.0.1:<port>`` or
  ``localhost:<port>`` is 421 (DNS rebinding); any ``Origin`` is 403 and there are no CORS headers at all; a method
  other than GET and POST is 405, whatever the verb. A POST that is not ``Content-Type: application/json`` is 415 and
  a body over 64 KB is 413, both after the token.
- **Bounded.** One deadline of 10 s covers the request line, the headers and the body, and at most 16 connections are
  served at once: the 17th is answered 503 and closed. Event streams count toward that cap.
- **Every response** carries ``Cache-Control: no-store`` and ``X-Content-Type-Options: nosniff``, and is JSON except
  the review report, which is ``text/markdown; charset=utf-8``.
- **The log.** One line per request in the Engine log: the method, the path without the query, the status and the
  duration. The token is never logged, and neither is any header.
- **The answers come from the MCP handlers.** ``/status``, ``/projects``, ``/findings``, ``/agents`` and ``/models``
  call the same dispatcher methods ``agimaestro_get_status``, ``agimaestro_list_findings``,
  ``agimaestro_agents_overview`` and ``agimaestro_models_overview`` call, so the two surfaces never disagree. The
  dispatcher is built with the execution tools off: the API can never reach one. ``/status`` reads the model notices
  without marking them delivered, so a read never consumes what the chat has not shown yet.
- **The SARIF document** (ADR 0016 §1) is ``sarif.build_sarif``'s own answer, the function ``agimaestro report
  export`` and the MCP tool ``agimaestro_export_report`` call, so the three surfaces return the same document.
- **The GUI's reads** (ADR 0018 §2) are the same builders the CLI and MCP use, never a copy: the project's settings
  are ``project_settings.get_settings`` (what `project-settings show` prints and ``agimaestro_project_settings``
  returns), ``/findings/<id>`` is ``finding_detail.finding_document`` (the listing's own fields plus the finding
  page's evidence, history, merges, repairs and rechecks), ``/jobs/<id>`` is ``jobs.job_document`` (what `jobs show`
  prints, with the step, the budget and the scrubbed log tail), ``/tools`` is ``tool_runner.tools_status`` (what
  `tools status` prints), ``/settings`` is ``gui_settings.settings_document`` (every table of ``config.toml`` the
  program reads, one group each, never a secret) and ``/alerts`` is ``alerts.collect`` (the
  program's warnings and errors with their remedies, the same document the MCP tool ``agimaestro_alerts`` returns).
  ``/notifications/webhook`` is whether the webhook channel is configured, by its scheme and host only: never the
  address's path, its query, a masked address or the secrets file's path.
  ``/status``'s ``engine`` also carries
  ``autostart`` (what `engine status` reports about the platform's entry, without a path or a command line, cached
  for a minute because the probe runs a platform tool) and ``maintenance_runs`` (the latest ``maintenance`` jobs,
  newest first, with the counts their result carries).
- **Jobs.** ``POST /jobs`` goes through exactly the MCP audit guards (``audit_launcher.start_audit_now``) with the
  trigger ``api``, so it counts toward the same daily limit as a chat audit. Any other kind is 400.
- **Never over HTTP** (ADR 0015 §5): APPLY and decision saving, approval, routing approval and policy, project
  settings, MCP registration, rubric and suppression approval, ``report upload``, ``tools pull``, ``engine install``,
  token rotation and the webhook's address. A path that is not listed here is 404, including one shaped like an MCP
  tool name.
- **The GUI** (ADR 0018 §1) is served by the same listener. ``/ui/`` is the packaged ``ui/`` directory, read
  through ``importlib.resources``, with a fixed MIME map, ``index.html`` for a client-side route, and the exact
  CSP and headers of ADR 0018 §1 on every answer. ``/ui/api/`` holds the GUI's own JSON routes (state, the
  password, the session, sign-out, the password change, the advisor panel, the decisions, the bell's two actions):
  every non-GET needs the exact same-origin ``Origin`` and ``X-AGI-Maestro: 1``, and a body is at most 16 KiB. A
  session cookie
  (``agm_session``, ``HttpOnly``, ``SameSite=Strict``, ``Path=/``) also authenticates the ``GET`` reads of
  ``/api/v1`` and the event stream; the bearer token never creates a session, and the two ``POST`` actions stay
  bearer-only. Cookies ignore ports, so a second ``agm_session`` another loopback service set is ignored: the session
  is the first value the Engine's store knows. The first visit also needs the one-time setup token ``agimaestro gui``
  prints in the URL's fragment (``gui-setup-token``, readable by the user only), so a process that reaches the page
  first cannot set the password; ``GET /ui/api/state`` only says whether one is required.
- **The bell** (ADR 0018 §2) is ``GET /api/v1/alerts`` and the two GUI actions ``POST /ui/api/alerts/<id>/dismiss``
  and ``/restore``. The document is ``alerts.collect``'s, built from the program's own records, so an alert whose
  facts change gets a new id and shows again; a dismissal is one row of ``alert_dismissals`` and only hides the id it
  names. The answer is cached for half a minute inside this object (the Overview card and the bell read it together)
  and a dismissal or a restore drops it. Both actions need a GUI session, and the bearer token reaches neither.
- **The decisions** (ADR 0018 §3) are ``POST /ui/api/decisions/preview`` and ``/commit``, and they are the only
  place a human decision is made over HTTP. Both need a GUI session; the commit asks for the GUI password when the
  family is critical, counts a wrong one toward the same persisted lock as sign-in, and refuses every family while
  the lock is on. The commit runs the family's own code path (``db.save_decisions``, ``finding_merge.unmerge_finding``,
  ``learning.undo_rule``, ``db.authorize_execution``, ``execution_approval.resume_execution``,
  ``executor.deliver_finalized_execution``) with
  ``channel = "gui"`` and ``decided_by`` the operating-system user. It checks the password first (a wrong one always
  counts), then recomputes the preview, so a state that moved is ``409 state_changed``. The preview runs the save
  path's own eligibility checks (``db.decision_refusals``), so a batch the commit would refuse is ``400 invalid`` with
  every refused item before the password is asked. ``execution.authorize`` and ``execution.resume`` show exactly what
  ``agimaestro approve`` and ``agimaestro approve --exec`` show, from the same functions (``execution_approval``), and
  an authorization's approval token is never returned. ``project.settings`` runs `project-settings set`'s own
  validation and its own ``set_settings``; ``config.set`` and ``config.reset`` are bounded by the allow-list of
  ``gui_settings`` and write one key of ``config.toml`` through ``config_edit``, which reads the result back with the
  program's own loader before it replaces the file. ``config.set_table`` replaces one whole table — an array of
  tables or a family of dotted tables — through ``config_edit.set_table``, and ``schedule.set``,
  ``schedule.enable``, ``schedule.disable``, ``project.register``, ``project.remove``, ``apply_policy.set``,
  ``apply_policy.remove`` and ``advisor.set`` run the terminal commands' own functions (ADR 0019 §2.3). The
  advisor's cards are ``GET /ui/api/advisor/proposals`` and
  ``POST /ui/api/advisor/proposals/<id>/dismiss``; a card decides nothing.
- **The operations** (ADR 0019 §2) are ``POST /ui/api/ops/preview`` and ``/commit``: exactly the mechanics, the
  registry and the answers of the two decision routes, which stay as their aliases. Every family carries a class
  (``routine``, ``critical`` or ``offmachine``) in the preview's answer, and ``critical`` stays ``class != "routine"``
  for the GUI of ADR 0018. A ``routine`` family — ``audit.start``, ``schedule.run_now``, ``jobs.cancel``,
  ``jobs.resume``, ``verification.recover``, ``maintenance.backup``, ``maintenance.integrity_check``,
  ``maintenance.prune``, ``notify.test`` and ``gui.logout_all`` — commits with the session alone; a ``critical`` or
  ``offmachine`` one also needs the password. ``gui.logout_all`` ends every session, so its answer carries the fresh
  cookie value this browser is signed in with.
- **The elevation window** (ADR 0019 §2.2) is ``POST /ui/api/elevate``: a correct GUI password opens ten minutes for
  this session, and ``GET /ui/api/state`` answers ``elevated_until``. A correct password at sign-in and at a
  ``critical``/``offmachine`` commit opens it too. Sign-out, the lock and the end of the session close it, and it
  never skips the password of a ``critical`` or ``offmachine`` operation. A wrong password at ``elevate`` counts
  toward the same persisted lock as sign-in.
- **The spending model operations and the Engine's control** (ADR 0019 §2, part 5) are the same two routes, and every
  one of them is ``critical``: ``models.sync``, ``models.measure``, ``models.probe``, ``models.research``,
  ``models.evidence``, ``models.setup``, ``models.propose``, ``models.dispatch``, ``remediations.replan``,
  ``execution.start``, ``engine.restart`` and ``engine.stop``. Each preview lists exactly what the operation will
  spend — the models, the calls each one makes, the quota pool each one draws from and the budget scope — from the
  program's own plans, and
  each refuses at the preview what the command refuses. A command that runs in the foreground in the terminal runs
  here as an Engine job (``model_task``, ``model_dispatch``, ``remediation_replan``, ``model_measure`` or
  ``execution``), never inside the
  request: the commit answers the job's id and its log. ``execution.start`` never returns or logs the approval token,
  and ``engine.restart`` and ``engine.stop`` go through the API's own ``engine_control`` seams, so a test drives them
  without starting or stopping a real Engine.
- **The reads of ADR 0019 §2.6** are ``GET /ui/api/projects/discover``: the list ``agimaestro discover-projects``
  prints, each item marked with the project that is already registered for its folders. It needs a GUI session, and
  it is never under ``/api/v1``.
- **The quota re-read** (ADR 0016 §2) is ``POST /ui/api/usage/quota-refresh``: the Usage screen's refresh button asks
  the server to read every installed backend's quota now (``quota_refresh.refresh_quotas``, the same path discovery
  and ``quota_reserve.read_pool_quota`` use) and answers how many samples were written per pool. It needs a GUI
  session, and a second call within ``QUOTA_REFRESH_MIN_SECONDS`` answers the last answer with ``cached: true``
  instead of starting another read.
- **The folder picker** is ``POST /ui/api/folders/pick``: the operating system's own window, opened by a child
  process on the Engine's machine (``agi_maestro.folder_picker``), answering the folder the owner picked, a
  cancellation, or why there was no window at all. One window at a time (``409 busy``), five minutes at most
  (``UNAVAILABLE TIMEOUT``), and the child is closed when the Engine stops. ``GET /ui/api/folders`` and
  ``GET /ui/api/folders/describe`` are what the GUI shows instead: the folders of one directory, and what the program
  sees at the path the owner is typing.
- **Repository text is untrusted** here as in MCP: it is returned as data and never interpreted.
"""

from __future__ import annotations

import copy
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

from agi_maestro import (
    __version__,
    advisor,
    advisor_permissions,
    gui_auth,
    mcp_auth,
    osplatform,
    paths,
    redaction,
)
from agi_maestro.db import connect
from agi_maestro.engine import jobs, schedules
from agi_maestro.engine.audit import AUDIT_KIND

API_PREFIX = "/api/v1"
TOKEN_PREFIX = "agm_engine_"
TOKEN_BYTES = 32
# A POST body is at most 64 KB (ADR 0015 §5).
MAX_BODY_BYTES = 64 * 1024
# At most 8 event streams; a ninth gets 503 (ADR 0015 §5).
MAX_STREAMS = 8
# At most 16 connections are served at once; the 17th gets 503 and is closed. Event streams count toward it.
MAX_CONNECTIONS = 16
# One deadline for the request line, the headers and the body: a client that trickles bytes cannot hold a thread.
REQUEST_DEADLINE_SECONDS = 10.0
# The stream polls the database every second, sends a keep-alive comment every 15 s and ends after an hour.
POLL_SECONDS = 1.0
KEEPALIVE_SECONDS = 15.0
STREAM_MAX_SECONDS = 3600.0
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
# The MCP tool's own page cap (`mcp_server.LIST_FINDINGS_MAX_LIMIT`): `/findings` pages exactly like it.
FINDINGS_MAX_LIMIT = 50
# The Engine screen shows the latest maintenance runs, newest first (ADR 0018 §2).
MAINTENANCE_RUNS_LIMIT = 10
# The autostart probe runs a platform tool (a scheduled task query, `systemctl` or `launchctl`), so its answer is kept
# for a minute inside the API object: a screen that refreshes does not start a process per request.
AUTOSTART_CACHE_SECONDS = 60.0
# The alerts document is rebuilt from the program's records, and the Overview card and the bell read it together: the
# answer is kept for half a minute inside the API object, and a dismissal or a restore drops it.
ALERTS_CACHE_SECONDS = 30.0
# The Usage screen's on-demand quota re-read (ADR 0016 §2): a second click within this many seconds answers the last
# answer instead of starting another read, so a double click never runs two readers.
QUOTA_REFRESH_MIN_SECONDS = 60.0
# How long a status read waits for a running autostart probe before it answers with what it has.
AUTOSTART_WAIT_SECONDS = 2.0
# A request that stalls mid-body or mid-write is dropped instead of holding its thread forever.
SOCKET_TIMEOUT_SECONDS = 30.0
# The query parameters that would carry a token: refused, whatever the header says (ADR 0015 §5).
TOKEN_PARAMETERS = frozenset(
    {"token", "access_token", "auth", "authorization", "api_key", "apikey", "bearer", "secret"}
)

# The GUI's own paths (ADR 0018 §1): the static files under `/ui/` and its JSON routes under `/ui/api/`.
UI_PREFIX = "/ui"
UI_API_PREFIX = "/ui/api"
# A `/ui/api` body is at most 16 KiB: a password and a few fields, never a document.
MAX_UI_BODY_BYTES = 16 * 1024
# A decision batch (up to 200 findings with their notes) is larger than any other GUI body.
MAX_UI_DECISION_BODY_BYTES = 256 * 1024
# The fixed MIME map of the GUI's files: an extension that is not here is a 404, never a guess.
UI_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
}
# The exact policy of ADR 0018 §1: no inline script or style, no object, no framing, no form to another origin.
UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
# Every `/ui/` answer carries these, the 404s included.
UI_HEADERS: dict[str, str] = {
    "Content-Security-Policy": UI_CSP,
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
# The GUI's advisor panel (ADR 0018 §4): one turn at a time for the whole GUI, and the thread that runs it. The
# thread belongs to this object, never to the job queue: a panel turn is not a job, and it dies with the Engine.
PANEL_TURN_THREAD_NAME = "agm-advisor-panel"
# How long a panel stream waits for the next event before it looks at its keep-alive and its stop flag.
PANEL_STREAM_POLL_SECONDS = 1.0
# How much answer text one running turn keeps for the streams that replay it (ADR 0018 §4): at most 4 MB. Beyond it
# the events already kept stay, no further delta is stored, and the rest of the answer arrives with `done.answer`.
PANEL_STREAM_MAX_TEXT_BYTES = 4 * 1024 * 1024


class ApiError(Exception):
    """A refusal the handler answers with a status and a JSON body.

    ``payload`` replaces the default ``{"error", "status"}`` body when a route has more to say: the rule a password
    broke, the attempts a wrong one left, the time a lock ends.
    """

    def __init__(self, status: int, message: str, *, payload: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)
        self.payload = dict(payload) if payload is not None else None


# --- the token -------------------------------------------------------------------------------------------------------

def token_path(home: Path | str) -> Path:
    """``engine-token`` in the data directory (ADR 0015 §5, §10b)."""
    return paths.engine_token_path(Path(home))


def new_token() -> str:
    """``agm_engine_`` followed by 32 random bytes in URL-safe base64."""
    return TOKEN_PREFIX + secrets.token_urlsafe(TOKEN_BYTES)


def read_token(home: Path | str) -> str | None:
    """The token on disk, or ``None`` when the file is missing or unreadable.

    Read on every request, so a rotation applies without restarting the Engine.
    """
    try:
        text = token_path(home).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        return None
    return text or None


def write_token(home: Path | str, token: str | None = None) -> str:
    """Write the token atomically, readable by the user only, and return it."""
    target = token_path(home)
    target.parent.mkdir(parents=True, exist_ok=True)
    value = str(token or new_token())
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # The mode above restricts nothing on Windows, where access is decided by ACLs: the platform layer sets
            # the user-only permission on the empty file, before the token is written, so the plaintext never sits
            # in a file another account can read. On POSIX a failure is an error; on Windows it is logged, because
            # ADR 0007 puts same-user processes in scope anyway.
            if not osplatform.restrict_to_user(tmp) and not osplatform.IS_WINDOWS:
                raise OSError(f"The token file could not be restricted to the user: {tmp}")
            handle.write(value + "\n")
        # Windows refuses to replace a file another process has open for reading; a reader is brief, so retry.
        for attempt in range(5):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return value


def ensure_token(home: Path | str) -> str:
    """The token, created when it is missing: the Engine calls this at its start (ADR 0015 §5)."""
    existing = read_token(home)
    if existing:
        return existing
    return write_token(home)


def rotate_token(home: Path | str) -> str:
    """Replace the token; the running Engine reads the file again on every request."""
    return write_token(home)


def rotate_token_document(home: Path | str) -> dict[str, Any]:
    """Replace the token and answer the document `engine rotate-token` prints (ADR 0015 §5).

    The one function the command and the GUI's ``engine.rotate_token`` family share. The command prints the token once,
    for the user to put in a client's configuration; the GUI drops it, because no GUI answer carries a secret
    (ADR 0019 §2.4). The running Engine reads the file on every request, so the old token stops working at once.
    """
    token = rotate_token(home)
    return {"status": "ROTATED", "token_path": str(token_path(home)), "token": token}


# --- the switch ------------------------------------------------------------------------------------------------------

def api_enabled(config: Mapping[str, Any] | None = None) -> bool:
    """``[engine] api``: on by default, and ``false`` turns the listener off (ADR 0015 §5)."""
    if config is None:
        try:
            config = paths.load_config()
        except Exception:  # noqa: BLE001 - a broken config file must not stop the Engine
            config = {}
    node = config.get("engine") if isinstance(config, Mapping) else None
    raw = node.get("api") if isinstance(node, Mapping) else None
    return raw if isinstance(raw, bool) else True


# --- small helpers ---------------------------------------------------------------------------------------------------

def _no_engine_start(*args: Any, **kwargs: Any) -> None:
    """The API runs inside the Engine, so a job it queues needs no Engine started for it."""
    return None


def _bearer_token(value: str | None) -> str | None:
    """The token of an ``Authorization: Bearer <token>`` header, or ``None`` for any other scheme."""
    if not value:
        return None
    scheme, _, rest = str(value).partition(" ")
    if scheme.strip().lower() != "bearer":
        return None
    token = rest.strip()
    return token or None


def _query_carries_token(query: str) -> bool:
    """Whether the query string names a token: a token is accepted only in the header (ADR 0015 §5)."""
    if not query:
        return False
    for name in parse_qs(query, keep_blank_values=True):
        lowered = name.strip().lower()
        if lowered in TOKEN_PARAMETERS or "token" in lowered:
            return True
    return False


def _is_json_content_type(value: str | None) -> bool:
    """Whether a ``Content-Type`` is ``application/json``, with or without parameters."""
    if not value:
        return False
    return str(value).split(";", 1)[0].strip().lower() == "application/json"


def _content_length(value: str | None) -> int | None:
    """A ``Content-Length`` as a non-negative integer, or ``None`` when it is missing or unusable."""
    if value is None:
        return None
    try:
        length = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return length if length >= 0 else None


def _parse_body(raw: bytes) -> dict[str, Any]:
    """A POST body as a JSON object; anything else is a 400."""
    if not raw:
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ApiError(400, "The body is not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ApiError(400, "The body must be a JSON object.")
    return parsed


def _text_param(query: Mapping[str, list[str]], name: str) -> str | None:
    """One query parameter, or ``None`` when it is absent or empty."""
    values = query.get(name) or []
    if not values:
        return None
    value = str(values[0]).strip()
    return value or None


def _int_param(
    query: Mapping[str, list[str]], name: str, default: int, *, minimum: int, maximum: int
) -> int:
    """One integer query parameter, clamped by a 400 when it is not an integer in range."""
    raw = _text_param(query, name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ApiError(400, f"{name} must be an integer.") from exc
    if value < minimum or value > maximum:
        raise ApiError(400, f"{name} must be between {minimum} and {maximum}.")
    return value


def _bool_param(query: Mapping[str, list[str]], name: str) -> bool:
    """One boolean query parameter: ``1``, ``true``, ``yes`` or ``on`` is true, anything else is false."""
    raw = _text_param(query, name)
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _optional_text(value: Any) -> str | None:
    """A body field as text, or ``None`` when it is absent or empty."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _resolved_path(value: Any) -> Path | None:
    """One path as the filesystem resolves it, or ``None`` when it cannot be read as one."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return Path(text).expanduser().resolve()
    except (OSError, ValueError):
        return None


def _registered_project_of(
    folders: list[str], registered: list[tuple[str, Path]]
) -> str | None:
    """The key of the registered project one discovered item's folders name, or ``None``.

    The relation is the program's own (``recovery.detect_project_id_for_path``): a folder is the registered
    repository, inside it, or contains it. A discovered item whose folders name no registered project is what the
    owner may register.
    """
    for folder in folders:
        resolved = _resolved_path(folder)
        if resolved is None:
            continue
        for project_key, repo_path in registered:
            if repo_path == resolved or repo_path.is_relative_to(resolved) or resolved.is_relative_to(repo_path):
                return project_key
    return None


def _rule_refusal(rule: str) -> ApiError:
    """The 400 a password that breaks a rule answers: the code the GUI translates, and the English message."""
    message = gui_auth.rule_message(rule)
    return ApiError(
        400,
        message,
        payload={"error": "password_rule", "rule": str(rule), "message": message, "status": 400},
    )


def _setup_token_refusal() -> ApiError:
    """The 403 a first visit without the one-time setup token answers (ADR 0018 §1).

    The code is stable, so the GUI shows the sentence that says how to get the token. The message says nothing about
    the password: a caller without the token never learns whether one would have passed the rules.
    """
    message = "The one-time setup token is required to set the GUI password."
    return ApiError(
        403,
        message,
        payload={"error": "setup_token_required", "message": message, "status": 403},
    )


def _invalid_decision(message: str, items: list[Mapping[str, str]] | None = None) -> ApiError:
    """The 400 a decision the program refuses answers: the reason, and every refused item when it names them."""
    payload: dict[str, Any] = {"error": "invalid", "message": message, "status": 400}
    if items is not None:
        payload["items"] = [dict(item) for item in items]
    return ApiError(400, message, payload=payload)


def _continuation_refusal_message(reason: str) -> str:
    """The English sentence a refused allow answers, naming what the owner fixes (ADR 0020 §3).

    The card is not answered, so the sentence says so: switching the permission mode (or repairing the workspace or
    the advisor) and answering again runs the action, and nothing was approved in the meantime.
    """
    if reason == "read_mode":
        return (
            "The advisor's permission mode is Read, so no turn could run the approved action; the card was left "
            "waiting. Switch `[advisor] permission_mode` to Manual or Auto and answer it again."
        )
    return (
        "No continuation turn can run the approved action now (the advisor's backend or workspace does not allow "
        "one); the card was left waiting. Fix the advisor's settings and answer it again."
    )


def _password_refusal(result: Mapping[str, Any]) -> ApiError:
    """The refusal a failed password check answers: 423 locked, 409 not set, 401 wrong."""
    error = str(result.get("error") or "wrong_password")
    if error == "locked":
        return ApiError(
            423,
            "The GUI is locked.",
            payload={"error": "locked", "locked_until": result.get("locked_until"), "status": 423},
        )
    if error == "not_set":
        return ApiError(409, "No GUI password is set.", payload={"error": "password_not_set", "status": 409})
    if error == "password_rule":
        return _rule_refusal(str(result.get("rule") or ""))
    return ApiError(
        401,
        "Wrong password.",
        payload={"error": "wrong_password", "attempts_left": result.get("attempts_left"), "status": 401},
    )


def _decision_password_refusal(result: Mapping[str, Any]) -> ApiError:
    """A decision's failed password check: as at sign-in, except a wrong password is 403 (the session is valid)."""
    if str(result.get("error") or "wrong_password") == "wrong_password":
        return ApiError(
            403,
            "Wrong password.",
            payload={"error": "wrong_password", "attempts_left": result.get("attempts_left"), "status": 403},
        )
    return _password_refusal(result)


def _sse(event: str, data: Any) -> bytes:
    """One server-sent event: the event name and one JSON line of data."""
    body = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str)
    return f"event: {event}\ndata: {body}\n\n".encode("utf-8")


def _report_file(home: Path, run: Mapping[str, Any]) -> Path | None:
    """The review report of a run, or ``None`` when it is not a file inside ``reports/``.

    ``report_path`` comes from the database, but a row that names a file outside the reports directory is not a
    report this API reads: the resolved path must stay inside ``paths.reports_dir(home)`` (ADR 0015 §5).
    """
    root = paths.reports_dir(Path(home)).resolve()
    raw = str(run.get("report_path") or "").strip()
    if raw:
        candidate = Path(raw)
        if not candidate.is_file():
            candidate = candidate / "review-report.md"
    else:
        candidate = root / str(run.get("run_id") or "") / "review-report.md"
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root) or not resolved.is_file():
        return None
    return resolved


def _origin_form_path(target: str) -> str | None:
    """The path of an origin-form request target, or ``None`` for any other form.

    Only ``/path?query`` is accepted: an absolute-form target (``http://evil.example/api/v1/status``), an
    authority-form one (``//evil.example/...``) and an asterisk-form one are refused (ADR 0015 §5).
    """
    if not target.startswith("/") or target.startswith("//"):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return parts.path or "/"


def ui_directory() -> Path:
    """The packaged ``ui/`` directory (ADR 0018 §1), read through ``importlib.resources``.

    Never ``__file__``: the package may be installed anywhere, and ``tests/test_paths.py`` forbids it.
    """
    from importlib import resources

    return Path(str(resources.files("agi_maestro").joinpath("ui")))


# --- the answers -----------------------------------------------------------------------------------------------------

# The autostart fields the API reports: the platform's mechanism, whether the entry is installed and enabled, the
# platform's own state word and the last result where the platform has one. The builder's `entry`, `task`, `env_file`,
# `unit`, `linger` and `reason` are left out: they name a file, a task path or a command line, and the API never
# answers with one (ADR 0018 §2). `probe_failed` is the one derived field: it says the probe could not answer, so a
# screen shows "unknown" instead of reading the missing facts as "not installed".
AUTOSTART_FIELDS: tuple[str, ...] = (
    "platform",
    "supported",
    "installed",
    "other_installation",
    "enabled",
    "state",
    "active",
    "loaded",
    "last_result",
    "last_run",
    "next_run",
)


def autostart_entry_document(status: Mapping[str, Any]) -> dict[str, Any]:
    """The autostart entry as `GET /status` reports it: the builder's answer without a path or a command line.

    ``probe_failed`` says the platform could not answer, which is what a reason in the builder's document means: the
    GUI then shows "unknown" instead of claiming the entry is not installed and disabled. The reason itself never
    leaves the machine (ADR 0018 §2).
    """
    document = {name: status[name] for name in AUTOSTART_FIELDS if name in status}
    if str(status.get("reason") or "").strip():
        document["probe_failed"] = True
    return document


def maintenance_run_document(job: Mapping[str, Any]) -> dict[str, Any]:
    """One maintenance run: its id, its state, its start and end, and the counts its result carries."""
    result = _json_value(job.get("result_json"))
    counts = result.get("counts") if isinstance(result, dict) else None
    return {
        "job_id": job.get("job_id"),
        "state": job.get("state"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "counts": dict(counts) if isinstance(counts, dict) else {},
    }


def _json_value(raw: Any) -> Any:
    """A JSON column's value, or ``None`` when it is empty or unreadable."""
    if raw is None:
        return None
    try:
        return json.loads(str(raw))
    except (TypeError, ValueError):
        return None


def _autostart_probe(home: Path) -> dict[str, Any]:
    """What `engine status` reports about the autostart entry: the runner's own builder, never a copy."""
    from agi_maestro.engine import runner

    return runner._autostart_status(home)


def _refused_workspace_folders(folders: Any, home: Path) -> list[str]:
    """The listed folders the workspace rule refuses, by path alone (ADR 0019 §3.2).

    One computation for the two places that need it: the ``409 workspace_required`` payload's ``refused`` and the
    ``workspace_refused`` of ``GET /ui/api/advisor/state``, so the notice the panel shows on open and the one it shows
    after a refused send can never name different folders. The English sentences stay in the 409's ``problems``; the
    panel names these paths in the owner's language.
    """
    return [
        folder
        for folder in folders or ()
        if advisor_permissions.workspace_reason(folder, home=home) is not None
    ]


class _PanelTurn:
    """One panel turn the API runs in its own thread (ADR 0018 §4).

    The events are kept in a list, so a stream that connects or reconnects late replays the turn from its start: every
    ``delta`` and ``tool`` event so far, in order, then the live ones, then ``done``. A condition wakes the streams
    when one arrives. ``done`` is set once the turn is over and its ``done`` event is the last one; ``stop`` is what
    ``POST /ui/api/advisor/turns/<id>/stop`` sets, and the turn's own thread kills the process tree when it sees it.
    ``continuation_of`` is the card a continuation turn was started for (ADR 0020 §3), and ``None`` for every other
    turn.

    The kept text is bounded (:data:`PANEL_STREAM_MAX_TEXT_BYTES`): once the deltas stored for the turn reach it, no
    further delta is stored, and a stream reads the rest of the answer from ``done.answer``. The events already kept
    are never dropped, and a ``tool`` or ``done`` event is always stored.
    """

    def __init__(
        self,
        turn_id: str,
        session_id: str,
        *,
        backend: str = "",
        model: str | None = None,
        permission_mode: str = advisor_permissions.MODE_READ,
        workspace: tuple[str, ...] = (),
        continuation_of: str | None = None,
    ) -> None:
        self.turn_id = str(turn_id)
        self.session_id = str(session_id)
        # What the turn is recorded with when it fails before its CLI ever runs: the advisor it was started for.
        self.backend = str(backend or "")
        self.model = model
        # The mode and the workspace the route decided and validated before it started the turn (ADR 0019 §3.4): the
        # turn runs with these, never with a configuration it reads again while it runs.
        self.permission_mode = str(permission_mode)
        self.workspace = tuple(str(folder) for folder in workspace)
        # The card a continuation turn was started for (ADR 0020 §3), and ``None`` for every other turn.
        self.continuation_of = continuation_of
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.done = threading.Event()
        self.stop = threading.Event()
        self._condition = threading.Condition()
        self._text_bytes = 0
        self._text_full = False

    def emit(self, event: str, data: Mapping[str, Any]) -> None:
        """Append one event and wake every stream waiting for it, unless its text is past the turn's bound."""
        with self._condition:
            if str(event) == "delta" and not self._keep_text(str(data.get("text") or "")):
                return
            self.events.append((str(event), dict(data)))
            self._condition.notify_all()

    def _keep_text(self, text: str) -> bool:
        """Whether one delta's text still fits the turn's bound; the bound counts the text's UTF-8 bytes."""
        if self._text_full:
            return False
        size = len(text.encode("utf-8"))
        if self._text_bytes + size > PANEL_STREAM_MAX_TEXT_BYTES:
            self._text_full = True
            return False
        self._text_bytes += size
        return True

    def finish(self, data: Mapping[str, Any]) -> None:
        """The turn's last event: its ``done``, with the status, the answer and the error."""
        self.emit("done", data)
        self.done.set()

    def wait(self, index: int, timeout: float) -> list[tuple[str, dict[str, Any]]]:
        """The events from ``index`` on, waiting at most ``timeout`` for one to arrive."""
        with self._condition:
            if index >= len(self.events) and not self.done.is_set():
                self._condition.wait(timeout)
            return list(self.events[index:])


class EngineApi:
    """The Engine's HTTP listener: a ``ThreadingHTTPServer`` in a thread of the Engine process.

    ``dispatcher`` is the MCP dispatcher the answers come from; ``ensure`` is what a queued audit calls instead of
    ``ensure_engine`` (the Engine is already running, so the default does nothing); ``autostart`` is the probe
    ``engine.autostart`` reads (the runner's own builder by default); ``log`` is the Engine log's ``write`` method,
    called once per request.
    """

    def __init__(
        self,
        *,
        home: Path | str,
        db_path: Path | str,
        clock: Callable[[], Any] | None = None,
        log: Callable[..., None] | None = None,
        dispatcher: Any | None = None,
        ensure: Callable[..., Any] | None = None,
        autostart: Callable[[Path], dict[str, Any]] | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        ui_dir: Path | str | None = None,
        advisor_launch: Mapping[str, Any] | None = None,
        engine_control: Mapping[str, Any] | None = None,
    ) -> None:
        self.home = Path(home)
        self.db_path = Path(db_path)
        self.clock = clock or jobs.utcnow
        self.log = log
        self.ensure = ensure or _no_engine_start
        # The Engine's own two seams (ADR 0019 §2): `restart` and `stop`, so a test drives `engine.restart` and
        # `engine.stop` without starting or stopping a real Engine.
        self.engine_control: dict[str, Any] = dict(engine_control or {})
        self.autostart_probe = autostart or _autostart_probe
        self._autostart_cache: tuple[Any, dict[str, Any]] | None = None
        self._autostart_lock = threading.Lock()
        self._autostart_refresh: threading.Event | None = None
        # The alerts document, cached for `ALERTS_CACHE_SECONDS`: the Overview card and the bell read it together.
        self._alerts_cache: tuple[Any, dict[str, Any]] | None = None
        self._alerts_lock = threading.Lock()
        # The Usage screen's on-demand quota re-read (ADR 0016 §2): the last answer and when it was made, so a second
        # click within `QUOTA_REFRESH_MIN_SECONDS` answers it instead of starting another read.
        self._quota_refresh_cache: tuple[Any, dict[str, Any]] | None = None
        self._quota_refresh_lock = threading.Lock()
        self.dispatcher = dispatcher if dispatcher is not None else _dispatcher(self.home, self.db_path)
        # The GUI's files and its sessions (ADR 0018 §1): the directory is injectable, so a test serves its own.
        self.ui_dir = Path(ui_dir) if ui_dir is not None else ui_directory()
        self.sessions = gui_auth.SessionStore(self.home, clock=self.clock)
        # The advisor panel (ADR 0018 §4): one turn at a time for the whole GUI, run in a thread of this object.
        # `advisor_launch` is what a turn is started with, so a test injects its own Popen, backend and killer and
        # never starts a real CLI.
        self.advisor_launch: dict[str, Any] = dict(advisor_launch or {})
        self._panel_lock = threading.Lock()
        self._panel_turn: _PanelTurn | None = None
        # The continuation turns waiting for the running one to end (ADR 0020 §3): a conversation has one turn at a
        # time, so an approval that arrives while a turn runs starts after it.
        self._panel_queue: list[dict[str, Any]] = []
        self._streams = threading.BoundedSemaphore(MAX_STREAMS)
        self._connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._stopping = threading.Event()
        self._server = _Server((host, int(port)), _Handler, self)
        self._thread = threading.Thread(target=self._serve, name="engine-api", daemon=True)

    # --- the listener ------------------------------------------------------------------------------------------------

    @property
    def port(self) -> int:
        """The port it bound: the real one, since it asks for port 0."""
        return int(self._server.server_address[1])

    @property
    def address(self) -> str:
        """The base URL a client uses."""
        return f"http://127.0.0.1:{self.port}{API_PREFIX}"

    def start(self) -> "EngineApi":
        # An Engine (re)start no longer denies the cards a previous run left waiting (ADR 0020 §4): the CLI process of
        # a running turn ended with the Engine, so its cards become cards of an ended turn, and the owner may still
        # answer them. Allowing one starts a continuation turn.
        self._mark_cards_of_ended_turns()
        self._thread.start()
        return self

    def _mark_cards_of_ended_turns(self) -> None:
        """Mark every waiting card as a card of an ended turn, and tell the owner once (ADR 0020 §3-§4).

        An Engine start calls it: no panel turn survives the Engine, so every card that was waiting belongs to a turn
        that ended. Each card that moved is a notification, so a webhook carries it off the machine, and the alerts
        list shows it until the owner answers it.
        """
        advisor_permissions.mark_all_turns_ended(self.db_path, clock=self.clock, app_home=self.home)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop accepting, end the streams and close the socket."""
        self._stopping.set()
        # A folder window still open is killed now, so `engine stop` never waits for a person to close it.
        from agi_maestro import folder_picker

        folder_picker.PICKER.close()
        # `shutdown()` blocks until the loop has finished, so it is only called while the loop runs.
        if self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(timeout)
        self._server.server_close()

    def _serve(self) -> None:
        # A short poll interval keeps `stop()` quick: the Engine stops on request, not after half a second.
        self._server.serve_forever(poll_interval=0.1)

    # --- authentication and hardening --------------------------------------------------------------------------------

    def host_allowed(self, host: str | None) -> bool:
        """Whether a ``Host`` header names this listener: ``127.0.0.1:<port>`` or ``localhost:<port>``."""
        if not host:
            return False
        value = str(host).strip().lower()
        port = self.port
        return value in (f"127.0.0.1:{port}", f"localhost:{port}")

    def same_origin(self, origin: str | None) -> bool:
        """Whether an ``Origin`` is exactly this listener's own: ``http://127.0.0.1:<port>`` or ``localhost``.

        ADR 0018 §1's amendment: a cookie-authenticated request may carry this value and nothing else, and a
        bearer-token request may carry no ``Origin`` at all.
        """
        if not origin:
            return False
        value = str(origin).strip().lower()
        port = self.port
        return value in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def authenticated(self, authorization: str | None, query: str) -> bool:
        """Whether the request carries the token in its ``Authorization`` header and nowhere else.

        The comparison is on UTF-8 bytes: ``hmac.compare_digest`` refuses two ``str`` with a non-ASCII character, and
        a header is decoded as latin-1, so a token like ``café`` would be a 500 instead of the 401 it is.
        """
        if _query_carries_token(query):
            return False
        token = read_token(self.home)
        if not token:
            return False
        presented = _bearer_token(authorization)
        if not presented:
            return False
        return hmac.compare_digest(presented.encode("utf-8"), token.encode("utf-8"))

    def acquire_stream(self) -> bool:
        """Take one of the eight stream slots, or ``False`` when they are all taken."""
        return self._streams.acquire(blocking=False)

    def release_stream(self) -> None:
        try:
            self._streams.release()
        except ValueError:  # released twice: never a reason to fail a request
            pass

    def acquire_connection(self) -> bool:
        """Take one of the sixteen connection slots, or ``False`` when they are all taken."""
        return self._connections.acquire(blocking=False)

    def release_connection(self) -> None:
        try:
            self._connections.release()
        except ValueError:  # released twice: never a reason to fail a request
            pass

    def log_request(self, method: str, path: str, status: int, started: float) -> None:
        """One line per request: the method, the path without the query, the status and the duration."""
        self.log_event(
            "API_REQUEST",
            method=str(method),
            path=str(path),
            status=int(status),
            duration_ms=round((time.monotonic() - started) * 1000, 1),
        )

    def log_event(self, event: str, **fields: Any) -> None:
        """One line in the Engine log, when the Engine gave the API one."""
        if self.log is None:
            return
        self.log(str(event), **fields)

    # --- the read endpoints ------------------------------------------------------------------------------------------

    def status_document(self) -> dict[str, Any]:
        """``GET /status``: what ``agimaestro_get_status`` answers, plus the Engine's own status.

        The notices are read without marking them delivered: a read endpoint never consumes them, so the chat and
        ``/notifications`` still see a notice as new (ADR 0015 §5).
        """
        document = dict(
            self.dispatcher.call_tool("agimaestro_get_status", {}, mark_notices_delivered=False)
        )
        document["engine"] = self.engine_document()
        return document

    def engine_document(self) -> dict[str, Any]:
        """The Engine's own status: its version, its uptime, the queue counts, its autostart entry and its maintenance.

        ``autostart`` is what `engine status` reports about the platform's entry, without a path or a command line;
        ``maintenance_runs`` is the latest ``maintenance`` jobs, newest first (ADR 0018 §2).
        """
        from agi_maestro.engine import runner

        info = runner.read_engine_state(self.home) or {}
        started = jobs.parse_timestamp(info.get("started_at"))
        uptime = round((self.clock() - started).total_seconds(), 1) if started is not None else None
        return {
            "running": bool(info),
            "pid": info.get("pid"),
            "version": info.get("version") or __version__,
            "started_at": info.get("started_at"),
            "uptime_seconds": uptime,
            "api_port": info.get("api_port"),
            "counts": jobs.state_counts(self.db_path),
            "running_jobs": [jobs.job_summary(job) for job in jobs.running_jobs(self.db_path)],
            "autostart": self.autostart_document(),
            "maintenance_runs": self.maintenance_runs_document(),
        }

    def autostart_document(self) -> dict[str, Any]:
        """``engine.autostart``: what `engine status` reports about the autostart entry, cached for a minute.

        The probe runs a platform tool, so the answer is kept for ``AUTOSTART_CACHE_SECONDS`` inside this object: a
        screen that refreshes does not start a process per request. The builder's path and command-line fields are
        left out (``AUTOSTART_FIELDS``).

        The probe runs in its own thread, so a slow platform tool never holds a screen: an answer that is older than
        a minute is returned as it is while the next one is read. Only a read that finds no answer at all waits, at
        most ``AUTOSTART_WAIT_SECONDS``, and answers ``{"checking": true}`` when there is still none.
        """
        with self._autostart_lock:
            cached = self._autostart_cache
            if cached is not None and (self.clock() - cached[0]).total_seconds() < AUTOSTART_CACHE_SECONDS:
                return dict(cached[1])
            done = self._autostart_refresh
            if done is None:
                done = threading.Event()
                self._autostart_refresh = done
                threading.Thread(
                    target=self._refresh_autostart, args=(done,), name="agm-autostart-probe", daemon=True
                ).start()
        if cached is None:
            done.wait(AUTOSTART_WAIT_SECONDS)
            with self._autostart_lock:
                cached = self._autostart_cache
        return dict(cached[1]) if cached is not None else {"checking": True}

    def warm(self) -> None:
        """Ask the platform about the login entry in the background, so that the first screen does not wait for it."""
        threading.Thread(target=self.autostart_document, name="agm-api-warm", daemon=True).start()

    def _refresh_autostart(self, done: threading.Event) -> None:
        """Run the probe once and store its answer; the runner's builder never raises, but a failure is reported."""
        try:
            document = autostart_entry_document(self.autostart_probe(self.home))
        except Exception:  # noqa: BLE001 - the status read reports what it could not read
            # A probe that raised knows nothing: the screen shows "unknown", never "not installed" (ADR 0018 §2).
            document = {"supported": False, "installed": False, "enabled": False, "probe_failed": True}
        with self._autostart_lock:
            self._autostart_cache = (self.clock(), document)
            self._autostart_refresh = None
        done.set()

    def maintenance_runs_document(self, *, limit: int = MAINTENANCE_RUNS_LIMIT) -> list[dict[str, Any]]:
        """``engine.maintenance_runs``: the latest ``maintenance`` jobs, newest first (ADR 0018 §2)."""
        from agi_maestro.maintenance import MAINTENANCE_KIND

        rows = jobs.list_jobs(self.db_path, kind=MAINTENANCE_KIND, limit=max(1, int(limit)))
        return [maintenance_run_document(row) for row in rows]

    def projects_document(self) -> dict[str, Any]:
        """``GET /projects``: the project rows ``agimaestro_get_status`` returns."""
        # The MCP handler's own internals, not a copy: the two surfaces cannot disagree (ADR 0015 §5).
        projects = self.dispatcher._status_projects(None)
        return {"projects": projects, "count": len(projects)}

    def projects_discover(self, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/projects/discover``: the Antigravity projects `discover-projects` prints (ADR 0019 §2.6).

        The list is the terminal command's own — ``cli.discover_antigravity_projects()``, the function
        ``agimaestro discover-projects`` calls — so the GUI and the terminal can never disagree about what is on this
        machine. Each item is marked ``registered`` against the registered projects by resolved path: a project whose
        repository is one of the item's folders, or inside one, is registered, and ``project_key`` names it. The
        discovery decides nothing: an unregistered item is what the owner may register, through the existing
        ``project.register`` family, which keeps its own preview, password and checks.

        A GUI session is required, exactly as for every other ``/ui/api`` route: the bearer token never reaches one.
        """
        self.require_session(session)
        from agi_maestro import cli

        discovered = cli.discover_antigravity_projects()
        registered: list[tuple[str, Path]] = []
        with connect(self.db_path) as conn:
            rows = conn.execute("SELECT project_key, repo_path FROM projects").fetchall()
        for row in rows:
            resolved = _resolved_path(row["repo_path"])
            if resolved is not None:
                registered.append((str(row["project_key"]), resolved))
        projects: list[dict[str, Any]] = []
        for item in discovered:
            folders = [str(folder) for folder in (item.get("folders") or [])]
            project_key = _registered_project_of(folders, registered)
            projects.append(
                {
                    "project_id": str(item.get("project_id") or ""),
                    "name": str(item.get("name") or ""),
                    "folders": folders,
                    "config_file": str(item.get("config_file") or ""),
                    "registered": project_key is not None,
                    "project_key": project_key,
                }
            )
        return {"projects": projects, "count": len(projects)}

    def folders_document(self, path: str | None = None, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/folders``: the folders of one directory, for the GUI's own picker.

        The fallback the GUI shows when the operating system has no window to offer (``POST /ui/api/folders/pick``
        answered ``UNAVAILABLE``): only folders, sorted by name ignoring case, at most 500 of them, hidden ones left
        out, each marked ``repo`` when it has a ``.git`` entry, with the drives (or ``/``) a picker starts from and the
        user's home. No path is the user's home. A folder that cannot be read is ``400`` with the sentence.

        A GUI session is required, exactly as for every other ``/ui/api`` read: the bearer token never reaches one, and
        the MCP server has no route here at all.
        """
        self.require_session(session)
        from agi_maestro import folder_picker

        try:
            return folder_picker.list_folders(path)
        except folder_picker.FolderError as exc:
            raise ApiError(400, str(exc)) from exc

    def folder_describe(self, path: str | None = None, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/folders/describe``: what the program sees at a path, while the owner types it.

        The user's home without a path. ``exists``, ``folder``, ``repo``, ``repo_root`` and ``branch`` are what
        `register` would store; ``suggested_key`` is the key `register` would give the folder, made unique against the
        registered projects and always valid; ``registered_as`` names the project the repository is registered as.
        Never a 400: a path that does not exist is ``exists: false``, which is what a half-typed path looks like.
        """
        self.require_session(session)
        from agi_maestro import folder_picker

        return folder_picker.describe_folder(path, self.db_path)

    def folders_pick(self, body: Mapping[str, Any], session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/folders/pick``: the operating system's own folder window, and its answer.

        The window is a child process on the machine the Engine runs on — never a window inside the Engine — and this
        call waits for it in the listener's own thread, so every other request is served meanwhile and ``engine stop``
        never waits for a window (``EngineApi.stop`` closes the child). One window at a time: a second request is
        ``409 busy``. Five minutes, then the child is closed and the answer is ``UNAVAILABLE TIMEOUT``.
        """
        self.require_session(session)
        from agi_maestro import folder_picker

        start = _optional_text(body.get("start")) or ""
        title = str(body.get("title") or "").strip()
        try:
            return folder_picker.PICKER.pick(start=start, title=title)
        except folder_picker.PickerBusy as exc:
            raise ApiError(
                409,
                "A folder window is already open.",
                payload={"error": "busy", "message": "A folder window is already open.", "status": 409},
            ) from exc

    def runs_document(self, *, project_key: str | None = None, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
        """``GET /runs``: the audit runs, newest first."""
        clauses: list[str] = []
        params: list[Any] = []
        if project_key:
            clauses.append("project_key=?")
            params.append(str(project_key))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with connect(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_runs{where} ORDER BY started_at DESC, rowid DESC LIMIT ?", params
            ).fetchall()
        return {"runs": [dict(row) for row in rows], "count": len(rows)}

    def run_document(self, run_id: str) -> dict[str, Any]:
        """``GET /runs/<run_id>``: one audit run."""
        return self._run_row(run_id)

    def findings_document(self, run_id: str, *, limit: int = DEFAULT_LIMIT, offset: int = 0) -> dict[str, Any]:
        """``GET /findings``: the MCP ``agimaestro_list_findings`` answer, paged the same way."""
        run = self._run_row(run_id)
        try:
            return self.dispatcher.call_tool(
                "agimaestro_list_findings",
                {
                    "project_key": str(run["project_key"]),
                    "run_id": str(run["run_id"]),
                    "limit": max(1, min(int(limit), FINDINGS_MAX_LIMIT)),
                    "offset": max(0, int(offset)),
                },
            )
        except ValueError as exc:
            # The MCP tool's own schema refused the page: the request is what is wrong, not the server.
            raise ApiError(400, str(exc)) from exc

    def report_text(self, run_id: str) -> str:
        """``GET /reports/<run_id>``: the review report, as Markdown."""
        run = self._run_row(run_id)
        target = _report_file(self.home, run)
        if target is None:
            raise ApiError(404, f"No review report for run '{run_id}'.")
        try:
            return target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ApiError(500, "The review report could not be read.") from exc

    def sarif_document(self, run_id: str, *, include_advisories: bool = False) -> dict[str, Any]:
        """``GET /reports/<run_id>/sarif``: the SARIF 2.1.0 document ``build_sarif`` builds (ADR 0016 §1)."""
        from agi_maestro.sarif import build_sarif

        self._run_row(run_id)  # an unknown run is 404, as every other run endpoint answers it
        return build_sarif(self.db_path, run_id, include_advisories=include_advisories)

    def jobs_document(
        self,
        *,
        state: str | None = None,
        kind: str | None = None,
        project_key: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """``GET /jobs``: the queue, newest first, as ``jobs list`` prints it."""
        try:
            rows = jobs.list_jobs(
                self.db_path, state=state, kind=kind, project_key=project_key, limit=limit
            )
        except ValueError as exc:
            raise ApiError(400, str(exc)) from exc
        return {"jobs": [jobs.job_summary(job) for job in rows], "count": len(rows)}

    def job_document(self, job_id: str) -> dict[str, Any]:
        """``GET /jobs/<job_id>``: one job, as ``jobs show`` prints it, with its budget usage (ADR 0015 §8).

        The document is ``jobs.job_document``'s, the same one `agimaestro jobs show --json` prints: the summary, the
        payload, the result, the command a ``NEEDS_ATTENTION`` job asks for, the budget, the step the job reached and
        the scrubbed tail of its log (ADR 0018 §2).
        """
        job = jobs.get_job(self.db_path, job_id)
        if job is None:
            raise ApiError(404, f"Unknown job '{job_id}'.")
        return jobs.job_document(job, db_path=self.db_path, home=self.home)

    def schedules_document(self) -> dict[str, Any]:
        """``GET /schedules``: the schedules ``agimaestro_schedule_status`` returns."""
        documents = schedules.list_documents(self.db_path)
        return {"schedules": documents, "count": len(documents)}

    def notifications_document(self) -> dict[str, Any]:
        """``GET /notifications``: the recent outbox rows with their channel states (ADR 0015 §6).

        The rows carry the event, the severity, the title, the ids, the link and the state of each channel, and
        nothing else: the webhook's address is never part of an answer, and a read never marks a notice delivered.
        """
        from agi_maestro import notifications

        rows = notifications.recent_rows(self.db_path)
        return {"notifications": rows, "count": len(rows)}

    def webhook_document(self) -> dict[str, Any]:
        """``GET /notifications/webhook``: whether a webhook is set, its origin and its format (ADR 0019 §2.4).

        The answer is the scheme and the host only — never the address's path, its query, a masked address or the
        secrets file's path — so the GUI can say whether the channel is configured without ever holding the secret.
        """
        from agi_maestro import notifications

        stored = notifications.read_webhook()
        if stored is None:
            return {"webhook": False, "origin": None, "format": None}
        return {
            "webhook": True,
            "origin": notifications.webhook_origin(str(stored["url"])),
            "format": str(stored["format"]),
        }

    def agents_document(self) -> dict[str, Any]:
        """``GET /agents``: the MCP ``agimaestro_agents_overview`` answer."""
        return self.dispatcher.call_tool("agimaestro_agents_overview", {})

    def models_document(self) -> dict[str, Any]:
        """``GET /models``: the MCP ``agimaestro_models_overview`` answer.

        It carries the edit mode's candidates too (``routing_candidates``, ADR 0011 §11), because the tool builds them:
        one document for the MCP read and the Models screen, so the screen can never offer a candidate the proposal
        engine or the approval would refuse.
        """
        return self.dispatcher.call_tool("agimaestro_models_overview", {})

    def learning_rules_document(self, *, project_key: str | None = None) -> dict[str, Any]:
        """``GET /learning/rules``: the learning rules (ADR 0016 §5), read-only.

        The document is ``learning.rules_document``'s, the same one `agimaestro learning rules --json` prints and the
        MCP tool ``agimaestro_learning_rules`` returns: the rules, the tombstones, the switch and the routing table
        under ``routing``. Undoing a rule and turning the suppression off are human-only and have no route: a request
        to them is a 404, not a refused one.
        """
        from agi_maestro import learning

        return learning.rules_document(self.db_path, project_key=project_key)

    def usage_document(self, *, period: str | None = None, group_by: str | None = None) -> dict[str, Any]:
        """``GET /usage``: the MCP ``agimaestro_usage`` answer, for one period and one grouping (ADR 0016 §2).

        The document is ``usage.build_usage``'s, the same one `agimaestro usage --json` prints. A period or a
        grouping the dashboard does not offer is a 400, and so is a ``[retention]`` table that cannot be read.
        """
        from agi_maestro import usage

        try:
            return usage.build_usage(
                self.db_path,
                period=period or usage.DEFAULT_PERIOD,
                group_by=group_by or usage.DEFAULT_GROUP_BY,
            )
        except ValueError as exc:
            raise ApiError(400, str(exc)) from exc

    def usage_quota_refresh(self, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/usage/quota-refresh``: re-read every installed backend's quota now (ADR 0016 §2).

        The Usage screen's "Yenile" button calls this before it reloads the document, so the reading it shows is the
        one the readers answer now and not the one the last discovery left. The read is the existing path
        (``quota_refresh.refresh_quotas``: ``Backend.read_quota`` then ``model_quota.record_samples``), run
        synchronously and bounded by the readers' own timeouts, and the answer says how many samples were written per
        pool. A GUI session is required, exactly as for every other ``/ui/api`` route: the bearer token never reaches
        one.

        A second call within ``QUOTA_REFRESH_MIN_SECONDS`` answers the last answer with ``cached: true`` instead of
        starting another read, so a double click never runs two readers and never writes two samples of one instant.
        A read that wrote samples drops the cached alerts document: a quota alert is built from those samples, and the
        bell must not keep the old pool percentages for its own cache's lifetime.
        """
        self.require_session(session)
        from agi_maestro import quota_refresh

        # The lock is held for the whole read (bounded by `quota_refresh.REFRESH_TIMEOUT_SECONDS`): a second click that
        # arrives while a read runs waits for it and then answers its result, so two readers never run at once.
        with self._quota_refresh_lock:
            now = self.clock()
            cached = self._quota_refresh_cache
            if cached is not None and (now - cached[0]).total_seconds() < QUOTA_REFRESH_MIN_SECONDS:
                return {**copy.deepcopy(cached[1]), "cached": True}
            document = quota_refresh.refresh_quotas(self.db_path, now=now)
            self._quota_refresh_cache = (self.clock(), document)
        self._invalidate_alerts_cache()
        return {**copy.deepcopy(document), "cached": False}

    def context_document(self, *, project_key: str | None = None) -> dict[str, Any]:
        """``GET /context``: the MCP ``agimaestro_runtime_context`` answer (ADR 0017 §1).

        The document is ``runtime_context.context_document``'s, the same one `agimaestro context show --json`
        prints: per project the stored declaration, the pins, who approved it and when, and whether it is ready or
        stale. An unknown project is a 404. Declaring or removing a context is human-only and has no route.
        """
        from agi_maestro import runtime_context

        try:
            return runtime_context.context_document(self.db_path, project_key)
        except runtime_context.ContextError as exc:
            raise ApiError(404, str(exc)) from exc

    def benchmarks_document(self, *, project_key: str | None = None) -> dict[str, Any]:
        """``GET /benchmarks``: the MCP ``agimaestro_benchmarks`` answer (ADR 0017 §3).

        The document is ``benchmarks.benchmarks_document``'s, the same one `agimaestro bench list --json` prints: per
        project the benchmarks and UI flows of both sources, the refused entries, the repository's approval state and
        the latest measurements. An unknown project is a 404. Nothing here runs a benchmark, and approving the
        repository's entries is human-only and has no route.
        """
        from agi_maestro import benchmarks

        try:
            return benchmarks.benchmarks_document(self.db_path, project_key)
        except benchmarks.BenchmarksError as exc:
            raise ApiError(404, str(exc)) from exc

    def apply_policy_document(self, *, project_key: str | None = None) -> dict[str, Any]:
        """``GET /apply-policy``: what `agimaestro apply-policy show` prints (ADR 0019 §2.6, a Read).

        One builder (``apply_policy.policy_document``) for the terminal and the API. An unknown project is a 404.
        Setting or removing the policy is the critical families ``apply_policy.set``/``remove`` under ``/ui/api/ops``.
        """
        from agi_maestro import apply_policy

        with connect(self.db_path) as conn:
            if project_key and conn.execute(
                "SELECT 1 FROM projects WHERE project_key=?", (project_key,)
            ).fetchone() is None:
                raise ApiError(404, f"Unknown project '{project_key}'.")
            return apply_policy.policy_document(conn, project_key)

    def runtime_sources_document(self, project_key: str) -> dict[str, Any]:
        """``GET /runtime/sources?project=P``: `agimaestro runtime list --project P --json`, without the raw spec.

        A source's raw spec (a ``command:`` argv, a file path) is shown as its ``display_spec`` only, the masked form the
        terminal prints. An unknown project is a 404. Adding, removing and the exposure are the off-machine families
        ``runtime.add``/``remove``/``exposure``; a pull is the routine family ``runtime.pull`` (ADR 0019 §2.1, §2.2).
        """
        from agi_maestro import runtime_signals

        with connect(self.db_path) as conn:
            if conn.execute("SELECT 1 FROM projects WHERE project_key=?", (project_key,)).fetchone() is None:
                raise ApiError(404, f"Unknown project '{project_key}'.")
        sources = [
            {key: value for key, value in source.items() if key != "spec"}
            for source in runtime_signals.list_sources(self.db_path, project_key=project_key)
        ]
        return {
            "project_key": project_key,
            "sources": sources,
            "count": len(sources),
            "runtime_exposure": runtime_signals.exposure_of(self.db_path, project_key),
        }

    def mcp_clients_document(self) -> dict[str, Any]:
        """``GET /mcp/clients``: every registered MCP client, as `agimaestro mcp list` shows it (ADR 0019 §2.1, a Read).

        The rows are ``mcp_auth.list_clients``'s public columns: never a token or its hash. Registering and revoking
        are the off-machine families ``mcp.register``/``mcp.revoke`` under ``/ui/api/ops``.
        """
        return {"clients": mcp_auth.list_clients(self.db_path)}

    def project_settings_document(self, project_key: str) -> dict[str, Any]:
        """``GET /projects/<key>/settings``: what `agimaestro project-settings show` prints (ADR 0018 §2).

        The document is ``project_settings.get_settings``'s, the same one the CLI prints and the MCP tool
        ``agimaestro_project_settings`` returns, so the three surfaces cannot disagree. An unknown project is a 404.
        Changing a project's settings stays human-only and has no route.
        """
        from agi_maestro import project_settings

        try:
            with connect(self.db_path) as conn:
                return project_settings.get_settings(conn, str(project_key))
        except project_settings.ProjectSettingsError as exc:
            raise ApiError(404, str(exc)) from exc

    def finding_document(self, finding_id: str) -> dict[str, Any]:
        """``GET /findings/<id>``: one finding with everything the GUI's finding page shows (ADR 0018 §2).

        The document is ``finding_detail.finding_document``'s: the fields ``agimaestro_list_findings`` gives the
        finding, plus its evidence sources, its decision history, its merges, its repair attempts and their rechecks,
        its file pointer, and ``runtime_seen``/``runtime_watch`` and ``learned_rank`` when they exist. An unknown id
        is a 404.
        """
        from agi_maestro import finding_detail

        try:
            return finding_detail.finding_document(self.db_path, str(finding_id))
        except finding_detail.FindingNotFound as exc:
            raise ApiError(404, str(exc)) from exc

    def tools_document(self) -> dict[str, Any]:
        """``GET /tools``: what `agimaestro tools status` prints (ADR 0018 §2).

        The document is ``tool_runner.tools_status``'s: the container runtime and every pinned tool's image, holder,
        PATH binary, effective mode and pinned assets. It never pulls an image and never runs one, and pulling stays
        human-only with no route. When a tool's pinned image is not present locally (no container runtime, or the
        image not pulled) and the tool is not ``container_only``, it runs that tool's own ``--version`` binary on the
        ``PATH`` to report the version it answers; semgrep's environment switches its version check and metrics ping
        off, so that call never reaches the network.
        """
        from agi_maestro import tool_runner

        try:
            return tool_runner.tools_status(self.home)
        except tool_runner.ToolConfigError as exc:
            # The packaged tool data is broken: a server-side problem, logged with its detail and answered plainly,
            # so no path of the installation travels in the answer.
            self.log_event("API_TOOLS_CONFIG_FAILED", error=redaction.sanitize_exception(exc))
            raise ApiError(500, "The tool configuration could not be read.") from exc

    def settings_document(self) -> dict[str, Any]:
        """``GET /settings``: every setting of ``config.toml`` the program reads (ADR 0019 §2.3).

        The document is ``gui_settings.settings_document``'s, built from that module's one tuple of groups: one group
        per table, with ``kind`` ``keys`` (a plain table: one entry per key, with its effective value, default,
        source, type, when a change applies and its bounds or choices), ``list`` (an array of tables: the items and
        the schema of one item) or ``map`` (a family of dotted tables: the entries and the schema of one entry).
        ``settings`` is the flat view of every ``keys`` setting, which is what the phase-8 screen's table reads. No
        answer carries a credential — none lives in ``config.toml`` — and a configuration the program would refuse
        is a 400 naming the table. The document is built with this Engine's own home, so ``[advisor] workspace`` is
        checked against the data directory the Engine actually uses, never the platform's default.
        """
        from agi_maestro import gui_settings

        try:
            return gui_settings.settings_document(home=self.home)
        except (gui_settings.SettingsError, paths.ConfigError) as exc:
            raise ApiError(400, str(exc)) from exc

    def upkeep_document(self, *, limit: Any = None, session: str | None = None) -> dict[str, Any]:
        """``GET /api/v1/upkeep`` and ``GET /ui/api/upkeep``: what the program did by itself (ADR 0025 §6).

        The document is ``upkeep.report.document``'s, the one ``agimaestro upkeep --json`` prints: the switch, the
        journal of the last actions newest first, the counts of a week, the settings the program tuned itself, the
        advisor's last review and the update state. Reading it asks no origin and starts nothing; ``limit`` bounds the
        actions (fifty by default, two hundred at most). ``session`` is required for the GUI's own route, exactly as
        for every other ``/ui/api`` read: the bearer token never reaches one.
        """
        from agi_maestro.upkeep import report

        try:
            return report.document(self.db_path, self.home, limit=limit, now=self.clock())
        except Exception as exc:  # noqa: BLE001 - a document that cannot be built is one server-side failure
            self.log_event("API_UPKEEP_FAILED", error=redaction.sanitize_exception(exc))
            raise ApiError(500, "The upkeep journal could not be read.") from exc

    # --- the GUI's own routes (ADR 0018 §1, §3) ----------------------------------------------------------------------

    def alerts_document(self) -> dict[str, Any]:
        """``GET /alerts``: the program's warnings and errors with their remedies (ADR 0018 §2).

        The document is ``alerts.collect``'s, the same one the MCP tool ``agimaestro_alerts`` returns and the GUI's
        bell lists: every alert with its stable id, its code, its severity, its subject, the facts the program
        recorded (scrubbed like ``jobs show``), its remedy and its dismissal state, plus the counts of the ones not
        dismissed. The autostart entry is this object's own cached answer, so a read never starts a platform tool.

        The answer is kept for ``ALERTS_CACHE_SECONDS`` inside this object, so the Overview card and the bell that
        refresh together build the document once; a dismissal or a restore drops the cached copy. A dismissed alert
        stays in the list with ``dismissed: true`` and does not count: the GUI shows it greyed out and offers
        ``restore``.
        """
        from agi_maestro import alerts

        with self._alerts_lock:
            now = self.clock()
            cached = self._alerts_cache
            if cached is not None and (now - cached[0]).total_seconds() < ALERTS_CACHE_SECONDS:
                return copy.deepcopy(cached[1])
        document = alerts.collect(self.db_path, self.home, now=now, autostart=self.autostart_document())
        with self._alerts_lock:
            self._alerts_cache = (now, document)
        return copy.deepcopy(document)

    def alerts_dismiss(self, alert_id: str, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/alerts/<id>/dismiss``: store one dismissal; the alert stays in the list, greyed out.

        A GUI session is required, exactly as for every other ``/ui/api`` route. The dismissal is stored per alert id,
        and an alert whose facts change gets a new id, so it shows again on its own. The cached document is dropped,
        so the next read shows the dismissal at once.
        """
        self.require_session(session)
        from agi_maestro import alerts

        result = alerts.dismiss(self.db_path, alert_id, now=self.clock())
        self._invalidate_alerts_cache()
        return result

    def alerts_restore(self, alert_id: str, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/alerts/<id>/restore``: remove one dismissal, so the alert counts again.

        The cached document is dropped, so the next read counts the alert again at once.
        """
        self.require_session(session)
        from agi_maestro import alerts

        result = alerts.restore(self.db_path, alert_id)
        self._invalidate_alerts_cache()
        return result

    def _invalidate_alerts_cache(self) -> None:
        """Drop the cached alerts document so the next read reflects a state change at once."""
        with self._alerts_lock:
            self._alerts_cache = None

    def _invalidate_autostart_cache(self) -> None:
        """Drop the cached autostart probe so the next status read re-probes the OS entry."""
        with self._autostart_lock:
            self._autostart_cache = None

    def gui_state(self, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/state``: whether a password is set, when, whether this client is signed in, and its window.

        No session is needed and nothing secret is in the answer: the first visit has to know whether to show the
        screen that sets the password. ``elevated_until`` is when this session's elevation window ends, or ``None``
        when it is closed (ADR 0019 §2.2). ``setup_token_required`` says the first visit needs the one-time token
        ``agimaestro gui`` prints; the token itself is never in an answer (ADR 0018 §1).
        """
        password_set = gui_auth.is_set(self.home)
        return {
            "password_set": password_set,
            "password_set_at": gui_auth.set_at(self.home),
            "signed_in": self.sessions.lookup(session) is not None,
            "locked_until": gui_auth.locked_until(self.home, clock=self.clock),
            "elevated_until": self.sessions.elevated_until(session),
            "setup_token_required": not password_set,
        }

    def gui_set_password(self, password: str, setup_token: Any = None) -> str:
        """``POST /ui/api/password``: set the password when none is set, and return the new session's cookie value.

        A password that is already set is a 409: only ``agimaestro gui --reset-password`` takes it back. The one-time
        setup token comes next and before the rules, so a caller without it learns nothing about the password: it is
        the token only the owner's own OS user can read, and the GUI gets it from the URL's fragment (ADR 0018 §1).
        A password that breaks a rule is a 400 carrying the rule's code, so the GUI translates it. The password is
        correct by construction, so it opens the session's elevation window, exactly as a sign-in does (ADR 0019
        §2.2).
        """
        if gui_auth.is_set(self.home):
            raise ApiError(409, "A GUI password is already set.")
        if not gui_auth.check_setup_token(self.home, setup_token):
            raise _setup_token_refusal()
        rule = gui_auth.password_rules(password)
        if rule is not None:
            raise _rule_refusal(rule)
        try:
            gui_auth.set_password(self.home, password, db_path=self.db_path, clock=self.clock)
        except gui_auth.GuiAuthError as exc:
            if exc.rule is not None:
                raise _rule_refusal(exc.rule) from exc
            # The exclusive create refused this request: another first visit created the file first, so this one
            # answers 409 without a session and without a second notification.
            raise ApiError(409, str(exc)) from exc
        value = self.sessions.create()
        self.sessions.elevate(value)
        return value

    def gui_sign_in(self, password: str) -> str:
        """``POST /ui/api/session``: a correct password gives a session and opens its elevation window.

        A wrong one counts toward the lock. The window is ten minutes for this session (ADR 0019 §2.2).
        """
        result = gui_auth.verify(self.home, password, db_path=self.db_path, clock=self.clock)
        if result.get("ok"):
            value = self.sessions.create()
            self.sessions.elevate(value)
            return value
        raise _password_refusal(result)

    def gui_sign_out(self, session: str | None) -> None:
        """``POST /ui/api/logout``: end this session, and its elevation window with it; the answer clears the cookie."""
        self.sessions.end(session)

    def gui_elevate(self, password: str, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/elevate``: the GUI password opens this session's ten-minute window (ADR 0019 §2.2).

        The window is for the advisor's permission cards and acting turns; it never skips the password of a
        ``critical`` or ``offmachine`` operation, which asks for it every time. A wrong password counts toward the
        same persisted lock as sign-in, and a locked GUI refuses before scrypt runs.
        """
        self.require_session(session)
        locked = gui_auth.locked_until(self.home, clock=self.clock)
        if locked is not None:
            raise ApiError(
                423,
                "The GUI is locked.",
                payload={"error": "locked", "locked_until": locked, "status": 423},
            )
        result = gui_auth.verify(self.home, password, db_path=self.db_path, clock=self.clock)
        if not result.get("ok"):
            raise _decision_password_refusal(result)
        return {"elevated_until": self.sessions.elevate(session)}

    def gui_change_password(self, current: str, new: str, session: str | None) -> str:
        """``POST /ui/api/password/change``: needs a session, and ends every other one (the epoch is bumped)."""
        if self.sessions.lookup(session) is None:
            raise ApiError(401, "A GUI session is required.")
        rule = gui_auth.password_rules(new)
        if rule is not None:
            raise _rule_refusal(rule)
        result = gui_auth.change_password(self.home, current, new, db_path=self.db_path, clock=self.clock)
        if not result.get("ok"):
            raise _password_refusal(result)
        # The epoch is one higher, so every session is invalid: this client gets a fresh cookie of its own, and the
        # current password it just proved opens that session's elevation window (ADR 0019 §2.2).
        self.sessions.end_all()
        value = self.sessions.create()
        self.sessions.elevate(value)
        return value

    # --- the decisions (ADR 0018 §3) ---------------------------------------------------------------------------------

    def decisions_preview(self, body: Mapping[str, Any], session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/decisions/preview``: what will happen, and the token that pins it.

        The preview is the family's own builder, so the confirmation shows exactly what the commit will do: the
        findings with their titles and files, the merged finding and the sources that come back, the rule with its
        counters. It runs the commit path's own eligibility checks, so a decision the commit would refuse is
        ``400 invalid`` with every refused item before the password is asked, and nothing is written.
        """
        self.require_session(session)
        from agi_maestro import gui_decisions

        try:
            return gui_decisions.preview(
                self.db_path,
                body.get("family"),
                body.get("payload"),
                clock=self.clock,
                home=self.home,
            )
        except gui_decisions.RefusedItems as exc:
            raise _invalid_decision(str(exc), exc.items) from exc
        except gui_decisions.DecisionError as exc:
            raise _invalid_decision(str(exc)) from exc

    def decisions_commit(self, body: Mapping[str, Any], session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/decisions/commit``: the password where it is asked, then the terminal path itself.

        The order is the one the owner experiences: a locked GUI refuses every family before anything else, the
        payload is validated, a ``critical`` or ``offmachine`` family asks for the password (a wrong one counts toward
        the same persisted counter as sign-in), and only then is the preview token compared, so a state that moved
        between the confirmation and the click is ``409 state_changed`` instead of a decision on something the owner
        never saw. A ``routine`` family commits with the session alone (ADR 0019 §2.1).

        A correct password opens this session's ten-minute elevation window (ADR 0019 §2.2); the window never skips
        this check, which has already run. The commit itself is the family's own code path, with ``channel = "gui"``
        and ``decided_by`` the operating-system user; ``execution.resume`` also gets the data directory and this API's
        no-op Engine start, because it enqueues the job that resumes the execution. ``gui.logout_all`` ends every
        session, so the answer carries the fresh cookie value this browser is signed in with.

        The recompute's plan is handed to the commit, so ``report.upload`` and ``advisories.export`` send the document
        and the issues the preview token verified instead of repeating the pre-flight's ``gh`` calls and the
        repository read a second time; a state that moved between the recompute and the commit is caught by the token
        check, which runs before the commit (ADR 0019 §2.1).
        """
        self.require_session(session)
        from agi_maestro import gui_decisions

        locked = gui_auth.locked_until(self.home, clock=self.clock)
        if locked is not None:
            raise ApiError(
                423,
                "The GUI is locked.",
                payload={"error": "locked", "locked_until": locked, "status": 423},
            )
        family = body.get("family")
        payload = body.get("payload")
        try:
            name, canonical, document, plan = gui_decisions.recompute(
                self.db_path, family, payload, home=self.home
            )
        except gui_decisions.RefusedItems as exc:
            raise _invalid_decision(str(exc), exc.items) from exc
        except gui_decisions.DecisionError as exc:
            raise _invalid_decision(str(exc)) from exc
        if document["critical"]:
            password = body.get("password")
            if not isinstance(password, str) or not password:
                raise ApiError(
                    401,
                    "This decision needs the GUI password.",
                    payload={"error": "password_required", "status": 401},
                )
            result = gui_auth.verify(self.home, password, db_path=self.db_path, clock=self.clock)
            if not result.get("ok"):
                raise _decision_password_refusal(result)
            self.sessions.elevate(session)
        if not gui_decisions.check_token(
            body.get("preview_token"), name, canonical, document["items"], clock=self.clock
        ):
            raise ApiError(
                409,
                "The state changed since the preview.",
                payload={"error": "state_changed", "status": 409},
            )
        proposal_id = _optional_text(body.get("proposal_id"))
        if proposal_id is not None:
            try:
                gui_decisions.proposal_gate(
                    self.db_path, proposal_id, name, canonical, document["items"], clock=self.clock
                )
            except gui_decisions.StateChanged as exc:
                raise ApiError(
                    409,
                    str(exc),
                    payload={"error": "state_changed", "message": str(exc), "status": 409},
                ) from exc
            except gui_decisions.DecisionError as exc:
                raise _invalid_decision(str(exc)) from exc
        try:
            result = gui_decisions.commit(
                self.db_path,
                name,
                canonical,
                jsonl_path=paths.events_log(self.home),
                app_home=self.home,
                ensure=self.ensure,
                engine_control=self.engine_control,
                plan=plan,
            )
        except gui_decisions.RefusedItems as exc:
            raise _invalid_decision(str(exc), exc.items) from exc
        except gui_decisions.DecisionError as exc:
            raise _invalid_decision(str(exc)) from exc
        except (RuntimeError, ValueError) as exc:
            # The terminal path's own refusal (an unverified APPLY, a run that is not ready): the same reason, as a
            # 400 the confirmation shows, and nothing written.
            raise _invalid_decision(str(exc)) from exc
        if proposal_id is not None:
            gui_decisions.confirm_proposal(self.db_path, proposal_id, clock=self.clock)
        self._invalidate_alerts_cache()
        if name in (gui_decisions.FAMILY_ENGINE_INSTALL, gui_decisions.FAMILY_ENGINE_UNINSTALL):
            self._invalidate_autostart_cache()
        answer: dict[str, Any] = {"family": name, "result": result}
        if name == gui_decisions.FAMILY_GUI_LOGOUT_ALL:
            # Every session ends (the epoch is one higher), so this browser gets a fresh cookie of its own, exactly
            # as a password change gives it one (ADR 0019 §2.1).
            self.sessions.end_all()
            answer["session"] = self.sessions.create()
        return answer

    # --- the advisor panel (ADR 0018 §4) -----------------------------------------------------------------------------

    def require_session(self, session: str | None) -> None:
        """Every ``/ui/api/advisor`` route needs a GUI session: the bearer token never reaches one."""
        if self.sessions.lookup(session) is None:
            raise ApiError(401, "A GUI session is required.")

    def require_elevation(self, session: str | None, password: Any) -> None:
        """The elevation window, or the GUI password (ADR 0019 §2.2).

        Answering a permission card and starting an acting turn both need one of the two: the window a correct
        password opened in the last ten minutes, or the password itself. A missing password is ``401
        password_required``, a wrong one is ``403 wrong_password`` (it counts toward the same persisted lock as
        sign-in), and a locked GUI is ``423``. A correct password opens the window, exactly as a Critical operation's
        commit does.
        """
        if self.sessions.elevated_until(session) is not None:
            return
        if not isinstance(password, str) or not password:
            raise ApiError(
                401,
                "This needs the GUI password.",
                payload={"error": "password_required", "status": 401},
            )
        locked = gui_auth.locked_until(self.home, clock=self.clock)
        if locked is not None:
            raise ApiError(
                423,
                "The GUI is locked.",
                payload={"error": "locked", "locked_until": locked, "status": 423},
            )
        result = gui_auth.verify(self.home, password, db_path=self.db_path, clock=self.clock)
        if not result.get("ok"):
            raise _decision_password_refusal(result)
        self.sessions.elevate(session)

    def advisor_permission_requests(
        self, turn: str | None = None, session: str | None = None
    ) -> dict[str, Any]:
        """``GET /ui/api/advisor/permissions``: the cards, one turn's or every waiting one (ADR 0019 §3.3).

        A card is ``request_id``, ``turn_id``, ``session_id``, ``tool_name``, ``summary`` (the exact command, or the
        file and the change), ``input`` (the tool's input as the CLI sent it), ``nonce`` (what the answer must carry),
        ``status``, ``scope``, ``answered_by``, ``created_at``, ``answered_at``, ``expires_at`` (empty for a card that
        waits for the owner forever), ``turn_ended_at`` (when the card's turn ended, ``None`` while it runs),
        ``continuation_turn_id`` (the turn an approval started), ``consumed_at`` (when that turn used it),
        ``locked_reason`` (why Auto asked, ADR 0020 §2), ``wait_started_at`` and ``wait_ended_at`` (the short wait the
        tool spent on it). Without ``turn`` the answer is every waiting card, so the panel can show one wherever the
        owner is; with it, every card of that turn, newest first.
        """
        self.require_session(session)
        requests = advisor_permissions.list_requests(
            self.db_path, turn_id=turn, waiting_only=not turn, clock=self.clock, app_home=self.home
        )
        return {"requests": requests, "count": len(requests)}

    def advisor_answer_permission(
        self, request_id: str, body: Mapping[str, Any], session: str | None = None
    ) -> dict[str, Any]:
        """``POST /ui/api/advisor/permissions/<request_id>/answer``: answer one card (ADR 0019 §3.3).

        ``decision`` is ``allow_once``, ``allow_turn`` or ``deny``, and ``nonce`` is the one the card was made with.
        Answering needs the elevation window or the GUI password (``401 password_required`` / ``403
        wrong_password``); a second answer, a replay or a wrong nonce is ``409``, and a card past its
        ``[advisor] card_expiry`` is ``410``. The answer is recorded with the audit event that says who gave it, and
        the waiting tool reads it from the database. ``elevated_until`` is when the window a correct password opened
        ends, exactly as the operations answer it, so the panel can stop asking for the password on every card.

        An allow of a card whose turn ended starts a continuation turn in the same conversation (ADR 0020 §3), and
        ``continuation_turn_id`` names it; a denial starts nothing, and a card whose turn still runs needs no new turn
        because the CLI is waiting for the answer. An allow of a card whose short wait ended while its turn went on
        working starts one too, because nothing is polling the card any more. ``continuation_refused`` says why an
        allow started no turn: ``read_mode`` when the conversation's mode is Read, ``unavailable`` when the advisor
        cannot run a panel turn at all, and ``None`` when no turn was needed.

        An allow that needs a continuation turn is refused with ``409`` and ``continuation_refused`` *before* the card
        is answered when that turn cannot start (the conversation is in Read, the workspace is invalid, the backend
        cannot run a panel turn): an answer is permanent, so consuming the card would approve an action nothing can
        run, and the owner's later retry would be a ``409`` on a card already answered.
        """
        self.require_session(session)
        request = advisor_permissions.get_request(self.db_path, request_id)
        if request is None:
            raise ApiError(404, f"Unknown permission request '{request_id}'.")
        self.require_elevation(session, body.get("password"))
        decision = body.get("decision")
        if str(decision or "").strip().lower() not in advisor_permissions.DECISIONS:
            raise ApiError(
                400,
                f"decision must be one of {', '.join(advisor_permissions.DECISIONS)}.",
                payload={"error": "invalid", "status": 400},
            )
        if str(decision or "").strip().lower() != advisor_permissions.DECISION_DENY:
            # The card is left waiting, so the owner can switch the mode (or fix the workspace) and answer again.
            refusal = self._continuation_problem(request) if self._continuation_needed(request) else None
            if refusal is not None:
                raise ApiError(
                    409,
                    _continuation_refusal_message(refusal),
                    payload={
                        "error": "continuation_refused",
                        "status": 409,
                        "request_id": str(request_id),
                        "continuation_refused": refusal,
                    },
                )
        try:
            answered = advisor_permissions.answer_request(
                self.db_path,
                request_id,
                decision=decision,
                nonce=body.get("nonce"),
                answered_by=advisor_permissions.os_user(),
                clock=self.clock,
                app_home=self.home,
            )
        except advisor_permissions.RequestExpired as exc:
            raise ApiError(
                410,
                str(exc),
                payload={"error": "expired", "request_id": str(request_id), "status": 410},
            ) from exc
        except advisor_permissions.RequestConflict as exc:
            raise ApiError(
                409,
                str(exc),
                payload={"error": "conflict", "request_id": str(request_id), "status": 409},
            ) from exc
        except advisor_permissions.PermissionRequestError as exc:
            raise ApiError(400, str(exc), payload={"error": "invalid", "status": 400}) from exc
        self._invalidate_alerts_cache()
        continuation = self._continuation_after_answer(answered)
        return {
            **answered,
            "elevated_until": self.sessions.elevated_until(session),
            "continuation_turn_id": continuation,
            "continuation_refused": self._continuation_refusal(answered, continuation),
        }

    def _continuation_refusal(self, answered: Mapping[str, Any], continuation: str | None) -> str | None:
        """Why an allowed card started no continuation turn, or ``None`` when it needed none (ADR 0020 §3).

        ``read_mode`` is the one the owner can fix: the conversation's mode is Read, so a continuation turn would have
        no tool to run the approved action with. ``unavailable`` is every other reason (no backend, a backend the
        panel cannot run, no workspace): the answer says so instead of leaving the owner with a card that looks
        answered and an action that never ran.
        """
        if continuation is not None:
            return None
        if str(answered.get("status") or "") != advisor_permissions.STATUS_ALLOWED:
            return None
        if not self._continuation_needed(answered):
            return None
        return self._continuation_problem(answered) or "unavailable"

    @staticmethod
    def _continuation_needed(card: Mapping[str, Any]) -> bool:
        """Whether an allow of this card needs a continuation turn, because nothing else can run the action.

        A card whose turn ended has no CLI left, and neither has one whose short wait ended while its turn went on
        working: the permission tool answered the CLI with the denial of ADR 0020 §3 and stopped polling. A card whose
        turn still runs and whose tool still waits needs no turn of its own.
        """
        if card.get("turn_ended_at"):
            return True
        return advisor_permissions.wait_ended_before_answer(card)

    def _continuation_problem(self, card: Mapping[str, Any] | None = None) -> str | None:
        """Why no continuation turn can start for this card, or ``None`` when one can (ADR 0020 §3).

        The one place the three questions are asked — the conversation and the card are real, the advisor can run a
        panel turn in the conversation's mode, and its workspace is valid — so the answer route's refusal and the
        refusal an answer reports can never disagree. ``read_mode`` is the one the owner fixes by switching
        ``[advisor] permission_mode``; ``unavailable`` is every other reason.
        """
        if card is not None:
            session_id = str(card.get("session_id") or "")
            if not session_id or not str(card.get("request_id") or ""):
                return "unavailable"
            if advisor.get_conversation(self.db_path, session_id) is None:
                return "unavailable"
        settings = self.advisor_settings()
        if settings.backend is None:
            return "unavailable"
        support = self.advisor_support(settings)
        if not advisor.panel_supported(support):
            return "unavailable"
        mode = settings.mode
        if not advisor_permissions.is_acting(mode):
            # Read cannot act: the approved action would have no tool to run with, so no turn is started.
            return "read_mode"
        if mode not in advisor_permissions.offered_modes(support):
            return "unavailable"
        folders = settings.workspace_folders
        if not folders or advisor_permissions.workspace_problems(folders, home=self.home):
            return "unavailable"
        return None

    def _continuation_after_answer(self, answered: Mapping[str, Any]) -> str | None:
        """Start a continuation turn for an allowed card nothing else will run, and answer its id (ADR 0020 §3).

        A card whose turn still runs and whose permission tool is still waiting needs nothing: the answer reaches the
        tool through the database and the CLI runs the action itself. A card whose turn ended has no CLI left to run
        it, and neither has a card whose short wait ended while its turn went on working: the tool answered the CLI
        with the denial of §3 and stopped polling, so an allow given afterwards would otherwise be lost. Both start an
        ordinary panel turn in the same conversation, in the conversation's mode, with the card's own approval. A
        denial starts nothing.
        """
        if str(answered.get("status") or "") != advisor_permissions.STATUS_ALLOWED:
            return None
        if answered.get("turn_ended_at"):
            return self._start_continuation_turn(answered)
        if not advisor_permissions.wait_ended_before_answer(answered):
            return None
        return self._start_continuation_turn(answered)

    def _start_continuation_turn(self, card: Mapping[str, Any]) -> str | None:
        """Queue or start the continuation turn one allowed card asks for (ADR 0020 §3).

        The turn is an ordinary panel turn of the card's conversation, in the conversation's mode, and it needs no
        password: the card's answer already needed the window or the password. Its prompt names the approved action
        exactly and tells the advisor to check the situation first. When the conversation already has a turn running,
        the continuation waits for it and starts when it ends.

        A conversation whose mode is Read starts nothing: a Read turn has no shell, no write tool and no permission
        tool, so it could not run the approved action. The answer's route refuses such an allow before the card is
        answered and says which reason it was, so the card stays waiting and the owner can switch the mode and answer
        again.
        """
        session_id = str(card.get("session_id") or "")
        request_id = str(card.get("request_id") or "")
        if not session_id or not request_id:
            return None
        if self._continuation_problem(card) is not None:
            return None
        settings = self.advisor_settings()
        mode = settings.mode
        folders = settings.workspace_folders
        turn = _PanelTurn(
            advisor.new_turn_id(),
            session_id,
            backend=settings.backend,
            model=settings.model,
            permission_mode=mode,
            workspace=folders,
            continuation_of=request_id,
        )
        advisor_permissions.link_continuation(self.db_path, request_id, turn.turn_id, clock=self.clock)
        message = advisor_permissions.continuation_prompt(card)
        with self._panel_lock:
            if self._panel_turn is not None:
                self._panel_queue.append(
                    {"turn": turn, "message": message, "screen": None}
                )
                return turn.turn_id
            self._panel_turn = turn
            threading.Thread(
                target=self._run_panel_turn,
                args=(turn, message, None),
                name=PANEL_TURN_THREAD_NAME,
                daemon=True,
            ).start()
        return turn.turn_id

    def advisor_settings(self) -> Any:
        """The configured advisor, or the settings of a configuration that cannot be read as "no advisor".

        A broken ``config.toml`` must not take the panel down: the panel says no advisor is set and names
        ``agimaestro advisor set``, exactly as it does when none is configured.
        """
        from agi_maestro.advisor_settings import AdvisorConfigError, AdvisorSettings

        try:
            return AdvisorSettings.from_config(paths.load_config())
        except (paths.ConfigError, AdvisorConfigError, ValueError):
            return AdvisorSettings()

    def advisor_support(self, settings: Any = None) -> Any:
        """The advisor support of the configured backend, or ``None`` when this machine has no such backend.

        The backend the panel would launch is the one the API was given (a test's own), else the configured one from
        the registry: the same choice ``advisor.panel_turn`` makes, so the state and the refusal never disagree with
        the turn that would run. A configuration this installation cannot read supports no panel turn, exactly as a
        broken config.toml reads as no advisor.
        """
        chosen = settings if settings is not None else self.advisor_settings()
        try:
            return advisor.advisor_support_for(
                chosen.backend, backend=self.advisor_launch.get("backend")
            )
        except Exception:  # noqa: BLE001 - a configuration that cannot be read supports no panel turn
            return None

    def advisor_state(self, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/advisor/state``: whether an advisor is set, which one, and the turn that is running.

        ``hint`` names ``agimaestro advisor set`` when none is configured, so the panel can say how to choose one
        (ADR 0018 §4); ``running_turn`` is the id of the panel turn that is running, or ``None``. ``panel_supported``
        is whether the configured backend can run a panel turn at all: only a backend that attaches the program's MCP
        server per launch carries the panel's short-lived token, so a ``REGISTRATION`` backend is refused, and the
        hint then names the backends the panel does support.

        ``permission_mode`` is the mode the next turn runs in and ``permission_modes_offered`` the modes the
        installed CLI lists (ADR 0019 §3.1): the panel's badge, its password prompt before an acting turn and its
        ``401 password_required`` fallback all read them, so the screen and the turn can never disagree.
        ``workspace`` is the folders the owner listed (ADR 0019 §3.2), so the panel can say before the owner types
        anything that an acting mode with no folder refuses every turn, and guide the fix in place.
        ``workspace_refused`` is the listed folders the rule refuses, by path alone — the same computation the
        ``409 workspace_required`` payload's ``refused`` makes — so the panel shows the "invalid folder" notice on
        open instead of only after a refused send, and clears it once the owner fixes the folders.
        """
        self.require_session(session)
        settings = self.advisor_settings()
        configured = settings.backend is not None
        support = self.advisor_support(settings)
        supported = configured and advisor.panel_supported(support)
        running = self._panel_turn
        folders = settings.workspace_folders
        return {
            "configured": configured,
            "backend": settings.backend,
            "model": settings.model,
            "panel_supported": supported,
            "hint": None if supported else advisor.panel_hint(settings.backend, advisor.panel_backends()),
            "running_turn": running.turn_id if running is not None else None,
            "permission_mode": settings.mode,
            "permission_modes_offered": list(advisor_permissions.offered_modes(support)),
            "workspace": list(folders),
            # The folders the rule refuses, by path alone: the panel names them in the owner's language, and the
            # English sentences stay in the 409's `problems` for the API's own message (ADR 0019 §3.2).
            "workspace_refused": _refused_workspace_folders(folders, self.home),
        }

    def advisor_conversations(self, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/advisor/conversations``: the panel's conversations, newest ``updated_at`` first."""
        self.require_session(session)
        conversations = [item.to_dict() for item in advisor.list_conversations(self.db_path)]
        return {"conversations": conversations, "count": len(conversations)}

    def advisor_create_conversation(
        self, body: Mapping[str, Any], session: str | None = None
    ) -> dict[str, Any]:
        """``POST /ui/api/advisor/conversations``: a new conversation, ``"New conversation"`` without a title."""
        self.require_session(session)
        try:
            conversation = advisor.create_conversation(self.db_path, title=body.get("title"))
        except ValueError as exc:
            raise ApiError(400, str(exc)) from exc
        return conversation.to_dict()

    def advisor_proposals(
        self, conversation_id: str | None = None, session: str | None = None
    ) -> dict[str, Any]:
        """``GET /ui/api/advisor/proposals``: the advisor's cards, newest first, with their status and staleness.

        A card is the advisor's proposal, never a decision (ADR 0018 §4): the panel shows it, and the owner confirms
        it through the same preview and commit as any other decision. ``conversation`` limits the answer to one
        panel conversation; without it every card is listed, so a proposal a chat client made is visible too. A
        pending card whose state moved is ``stale``, and a card past its 24 hours is ``expired``.
        """
        self.require_session(session)
        from agi_maestro import gui_decisions

        proposals = gui_decisions.list_proposals(
            self.db_path, conversation_id=conversation_id, clock=self.clock
        )
        return {"proposals": proposals, "count": len(proposals)}

    def advisor_dismiss_proposal(self, proposal_id: str, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/advisor/proposals/<id>/dismiss``: the card goes away, and nothing is decided."""
        self.require_session(session)
        from agi_maestro import gui_decisions

        try:
            return gui_decisions.dismiss_proposal(self.db_path, proposal_id, clock=self.clock)
        except gui_decisions.DecisionError as exc:
            raise ApiError(404, str(exc)) from exc

    def advisor_conversation(self, conversation_id: str, session: str | None = None) -> dict[str, Any]:
        """``GET /ui/api/advisor/conversations/<id>``: the conversation and its turns, oldest first."""
        self.require_session(session)
        conversation = advisor.get_conversation(self.db_path, conversation_id)
        if conversation is None:
            raise ApiError(404, f"Unknown advisor conversation '{conversation_id}'.")
        document = conversation.to_dict()
        document["turns"] = [
            advisor.turn_document(turn)
            for turn in advisor.list_conversation_turns(self.db_path, conversation_id)
        ]
        return document

    def advisor_rename_conversation(
        self, conversation_id: str, body: Mapping[str, Any], session: str | None = None
    ) -> dict[str, Any]:
        """``POST /ui/api/advisor/conversations/<id>/rename``: ``{"title"}``, 1-120 characters, trimmed."""
        self.require_session(session)
        title = body.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ApiError(400, "title is required.")
        try:
            conversation = advisor.rename_conversation(self.db_path, conversation_id, title)
        except ValueError as exc:
            raise ApiError(400, str(exc)) from exc
        if conversation is None:
            raise ApiError(404, f"Unknown advisor conversation '{conversation_id}'.")
        return conversation.to_dict()

    def _stop_panel_turn_locked(self, running: _PanelTurn) -> bool:
        """Stop ``running`` under ``self._panel_lock``: signal stop, revoke its token, deny waiting cards."""
        if running.done.is_set():
            return False
        running.stop.set()
        mcp_auth.revoke(
            self.db_path, advisor.panel_token_name(running.session_id, running.turn_id)
        )
        # A card whose turn is stopping can never be answered, so it is a denial at once (ADR 0019 §3.3).
        advisor_permissions.deny_waiting(
            self.db_path, running.turn_id, reason="the turn was stopped", clock=self.clock, app_home=self.home
        )
        return True

    def advisor_delete_conversation(
        self, conversation_id: str, session: str | None = None
    ) -> dict[str, Any]:
        """``POST /ui/api/advisor/conversations/<id>/delete``: the conversation and its turns go together.

        If this conversation currently has a running panel turn, that turn is stopped first through the same path as
        the Stop button (token revoked, waiting permission cards denied, and any queued continuations for this
        conversation dropped) so no orphaned CLI process remains to block subsequent turns with ``409 turn_running``.
        """
        self.require_session(session)
        if advisor.get_conversation(self.db_path, conversation_id) is None:
            raise ApiError(404, f"Unknown advisor conversation '{conversation_id}'.")
        stopped_turn: _PanelTurn | None = None
        with self._panel_lock:
            self._panel_queue = [
                queued for queued in self._panel_queue if queued["turn"].session_id != str(conversation_id)
            ]
            running = self._panel_turn
            if running is not None and running.session_id == str(conversation_id):
                self._stop_panel_turn_locked(running)
                stopped_turn = running
        if stopped_turn is not None:
            stopped_turn.done.wait(timeout=5.0)
        if not advisor.delete_conversation(self.db_path, conversation_id):
            raise ApiError(404, f"Unknown advisor conversation '{conversation_id}'.")
        return {"deleted": True}

    def advisor_start_turn(
        self, conversation_id: str, body: Mapping[str, Any], session: str | None = None
    ) -> dict[str, Any]:
        """``POST /ui/api/advisor/conversations/<id>/turns``: start one panel turn and answer its id at once.

        One turn runs at a time for the whole GUI: a second one is ``409 turn_running``, and a turn without an
        advisor is ``409 no_advisor``. A backend the panel cannot run is ``409 advisor_backend_unsupported``: only a
        backend that attaches the program's MCP server per launch carries the panel's short-lived token, so a
        ``REGISTRATION`` backend would run the turn with its registration's long-lived token and the panel's
        allow-list would not apply. The turn runs in a thread of this object, never in the job queue, and its events
        are what ``GET /ui/api/advisor/turns/<id>/stream`` reads.

        An acting turn (ADR 0019 §3.4) needs the elevation window or the GUI password, because in Auto and Full it
        acts without a card: without either it is ``401 password_required``, with the same ``password`` field as the
        operations. A mode the installed CLI does not offer is ``409 permission_mode_unsupported``, and an acting mode
        with no usable ``[advisor] workspace`` is ``409 workspace_required``, whose payload says whether the list is
        empty (``reason: missing``) or names a folder the advisor may not work in (``reason: invalid``, with the
        ``problems``): both name the setting to change, and the panel says it in the owner's language.

        The mode and the workspace are decided here, once, and handed to the turn (ADR 0019 §3.4): the turn never
        re-reads the configuration, so a change made while it runs cannot move it. ``elevated_until`` is when the
        window a correct password opened ends, exactly as the operations answer it.
        """
        self.require_session(session)
        conversation = advisor.get_conversation(self.db_path, conversation_id)
        if conversation is None:
            raise ApiError(404, f"Unknown advisor conversation '{conversation_id}'.")
        message = body.get("message")
        if not isinstance(message, str) or not message.strip():
            raise ApiError(400, "message is required.")
        if len(message.strip()) > advisor.MAX_PANEL_MESSAGE_CHARS:
            raise ApiError(
                400, f"message is limited to {advisor.MAX_PANEL_MESSAGE_CHARS} characters."
            )
        settings = self.advisor_settings()
        if settings.backend is None:
            raise ApiError(
                409,
                "No advisor is set: choose one in Settings > Advisor, or run `agimaestro advisor set`.",
                payload={"error": "no_advisor", "status": 409},
            )
        support = self.advisor_support(settings)
        if not advisor.panel_supported(support):
            raise ApiError(
                409,
                (f"The '{settings.backend}' advisor cannot run panel turns: choose a supported one in "
                 "Settings > Advisor, or run `agimaestro advisor set`."),
                payload={
                    "error": "advisor_backend_unsupported",
                    "backend": settings.backend,
                    "status": 409,
                },
            )
        mode = settings.mode
        folders: tuple[str, ...] = ()
        if advisor_permissions.is_acting(mode):
            offered = advisor_permissions.offered_modes(support)
            if mode not in offered:
                message = (
                    f"The '{settings.backend}' CLI does not offer the '{mode}' permission mode: it offers "
                    f"{', '.join(offered)}. Change `[advisor] permission_mode`."
                )
                raise ApiError(
                    409,
                    message,
                    payload={
                        "error": "permission_mode_unsupported",
                        "mode": mode,
                        "offered": list(offered),
                        "message": message,
                        "status": 409,
                    },
                )
            folders = settings.workspace_folders
            problems = advisor_permissions.workspace_problems(folders, home=self.home)
            if not folders or problems:
                reason = (
                    "name the folders the advisor may work in"
                    if not folders
                    else "; ".join(problems)
                )
                message = f"The '{mode}' permission mode needs `[advisor] workspace`: {reason} (ADR 0019 §3.2)."
                # The folders the rule refused, by path alone: the panel names them in the owner's language, and the
                # English sentences stay in `problems` for the API's own message (ADR 0019 §3.2).
                refused = _refused_workspace_folders(folders, self.home)
                raise ApiError(
                    409,
                    message,
                    payload={
                        "error": "workspace_required",
                        "mode": mode,
                        # `missing` is an empty list and `invalid` a folder the advisor may not work in: the panel
                        # says which in the owner's language instead of showing this English sentence (ADR 0019 §3.2).
                        "reason": "missing" if not folders else "invalid",
                        "refused": refused,
                        "problems": list(problems),
                        "workspace": list(folders),
                        "message": message,
                        "status": 409,
                    },
                )
            # The window or the password (ADR 0019 §2.2, §3.4): in Auto and Full the turn acts without a card.
            self.require_elevation(session, body.get("password"))
        screen = advisor.sanitize_screen(body.get("screen"))
        with self._panel_lock:
            if self._panel_turn is not None:
                raise ApiError(
                    409,
                    "A panel turn is already running.",
                    payload={"error": "turn_running", "status": 409},
                )
            turn = _PanelTurn(
                advisor.new_turn_id(),
                conversation_id,
                backend=settings.backend,
                model=settings.model,
                permission_mode=mode,
                workspace=folders,
            )
            self._panel_turn = turn
            threading.Thread(
                target=self._run_panel_turn,
                args=(turn, message.strip(), screen),
                name=PANEL_TURN_THREAD_NAME,
                daemon=True,
            ).start()
        return {"turn_id": turn.turn_id, "elevated_until": self.sessions.elevated_until(session)}

    def advisor_stop_turn(self, turn_id: str, session: str | None = None) -> dict[str, Any]:
        """``POST /ui/api/advisor/turns/<id>/stop``: ask the running turn to stop; its stream ends ``STOPPED``.

        The running turn is read under the panel's lock, the one its own thread clears it with, so a stop that races
        the end of a turn answers ``{"stopping": false}`` instead of setting a flag nothing will read. The turn's
        token is revoked here, before its cards are denied: the token is the turn's lease, so a permission tool call
        that arrives while the process is still shutting down finds no active token and records no card
        (ADR 0019 §3.3).
        """
        self.require_session(session)
        with self._panel_lock:
            running = self._panel_turn
            if running is not None and running.turn_id == str(turn_id):
                return {"stopping": self._stop_panel_turn_locked(running)}
        if advisor.get_turn(self.db_path, turn_id) is None:
            raise ApiError(404, f"Unknown advisor turn '{turn_id}'.")
        return {"stopping": False}

    def advisor_turn_source(self, turn_id: str) -> Any:
        """What a panel turn's stream reads: the running turn, or the stored one (ADR 0018 §4).

        An unknown id is a 404, answered before the stream's headers are sent.
        """
        running = self._panel_turn
        if running is not None and running.turn_id == str(turn_id):
            return running
        turn = advisor.get_turn(self.db_path, turn_id)
        if turn is None:
            raise ApiError(404, f"Unknown advisor turn '{turn_id}'.")
        return turn

    def stream_advisor_turn(
        self, write: Callable[[bytes], None], source: Any, session: str | None
    ) -> None:
        """One panel turn's events, always from the turn's start (ADR 0018 §4).

        A running turn replays every ``delta`` and ``tool`` event it has kept, then the live ones, then ``done``; a
        finished turn answers one ``delta`` with its stored answer, its ``tool`` events and ``done``. A client that
        opens or reopens a stream therefore starts the answer and the tool chips from empty.
        """
        if isinstance(source, _PanelTurn):
            self._stream_panel_turn(write, source, session)
            return
        if source.answer:
            write(_sse("delta", {"text": source.answer}))
        for call in source.tool_calls:
            name = str(call.get("name") or "")
            if name:
                write(_sse("tool", {"name": name}))
        write(
            _sse(
                "done",
                {
                    "status": source.status,
                    "answer": source.answer,
                    "error": source.error,
                    "error_code": source.error_code,
                },
            )
        )

    def _stream_panel_turn(
        self, write: Callable[[bytes], None], turn: _PanelTurn, session: str | None
    ) -> None:
        """Write one running turn's events from its start, with a ``: keepalive`` comment every 15 s.

        The session is re-checked on every poll, as the ``/events`` stream re-checks its credential (ADR 0018 §1): a
        sign-out, a ``gui --logout-all`` or a password change ends the stream instead of leaving it to read the rest
        of the turn.
        """
        index = 0
        next_keepalive = time.monotonic() + KEEPALIVE_SECONDS
        try:
            while not self._stopping.is_set():
                if self.sessions.lookup(session) is None:
                    self.log_event("API_ADVISOR_STREAM_SESSION_ENDED")
                    return
                events = turn.wait(index, PANEL_STREAM_POLL_SECONDS)
                for name, data in events:
                    write(_sse(name, data))
                index += len(events)
                if turn.done.is_set():
                    return
                if time.monotonic() >= next_keepalive:
                    write(b": keepalive\n\n")
                    next_keepalive = time.monotonic() + KEEPALIVE_SECONDS
        except OSError:
            # The client closed the connection: the turn keeps running, and nothing is left to write.
            return

    def _run_panel_turn(
        self, turn: _PanelTurn, message: str, screen: Mapping[str, Any] | None
    ) -> None:
        """Run one panel turn in this object's thread and finish its event list whatever happened.

        The mode and the workspace are the ones the route decided and validated before it started this thread
        (ADR 0019 §3.4): the turn runs with them and never reads the configuration again.
        """
        try:
            result = advisor.panel_turn(
                message,
                db_path=self.db_path,
                app_home=self.home,
                session_id=turn.session_id,
                screen=screen,
                turn_id=turn.turn_id,
                permission_mode=turn.permission_mode,
                workspace=turn.workspace,
                on_delta=lambda text: turn.emit("delta", {"text": text}),
                on_tool=lambda name: turn.emit("tool", {"name": name}),
                on_permission=lambda event, data: turn.emit(event, data),
                stop=turn.stop,
                continuation_of=turn.continuation_of,
                **self.advisor_launch,
            )
            turn.finish(
                {
                    "status": result.status,
                    "answer": result.answer,
                    "error": result.error,
                    "error_code": advisor.error_code_for_status(result.status),
                }
            )
        except Exception as exc:  # noqa: BLE001 - a failed turn is a `done` with FAILED, never a dead stream
            error = redaction.sanitize_exception(exc)
            code = advisor.error_code_for_exception(exc)
            self.log_event("API_ADVISOR_TURN_FAILED", error=error, error_code=code)
            self._record_failed_turn(turn, message, screen, error, code)
            turn.finish({"status": "FAILED", "answer": "", "error": error, "error_code": code})
        finally:
            self._finish_panel_turn(turn)

    def _finish_panel_turn(self, turn: _PanelTurn) -> None:
        """Clear the running turn and start the next continuation that waited for it (ADR 0020 §3).

        A continuation turn an approval asked for while another turn ran is queued, and it starts here, in the same
        conversation's mode, as soon as the running turn is over.
        """
        with self._panel_lock:
            if self._panel_turn is not turn:
                return
            self._panel_turn = None
            if not self._panel_queue:
                return
            queued = self._panel_queue.pop(0)
            self._panel_turn = queued["turn"]
        threading.Thread(
            target=self._run_panel_turn,
            args=(queued["turn"], queued["message"], queued["screen"]),
            name=PANEL_TURN_THREAD_NAME,
            daemon=True,
        ).start()

    def _record_failed_turn(
        self,
        turn: _PanelTurn,
        message: str,
        screen: Mapping[str, Any] | None,
        error: str,
        error_code: str | None = None,
    ) -> None:
        """Record a panel turn that failed before or outside its CLI, so a later stream or reload shows it.

        ``advisor.panel_turn`` records the turn it ran; a budget refusal, a missing CLI or an unexpected error in this
        thread raises before that, and the client was already told the turn's id. The row is written once, and a
        recording that fails is logged rather than allowed to kill the stream. ``error_code`` is the code the GUI
        localizes the failure with, so the stored turn and the stream's ``done`` agree.
        """
        try:
            if advisor.get_turn(self.db_path, turn.turn_id) is not None:
                return
            advisor.record_turn(
                self.db_path,
                advisor.failed_turn(
                    turn.turn_id,
                    question=message,
                    error=error,
                    backend=turn.backend,
                    model=turn.model,
                    session_id=turn.session_id,
                    screen=screen,
                    error_code=error_code,
                ),
            )
        except Exception as exc:  # noqa: BLE001 - a turn that cannot be recorded still ends its stream
            self.log_event("API_ADVISOR_TURN_RECORD_FAILED", error=redaction.sanitize_exception(exc))

    # --- the job endpoints -------------------------------------------------------------------------------------------

    def create_job(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """``POST /jobs``: one audit, through exactly the MCP guards, with the trigger ``api``."""
        from agi_maestro import audit_launcher

        kind = str(body.get("kind") or "").strip()
        if kind != AUDIT_KIND:
            raise ApiError(400, f"Only the '{AUDIT_KIND}' kind can be started over the API.")
        project_key = _optional_text(body.get("project_key"))
        if not project_key:
            raise ApiError(400, "project_key is required.")
        try:
            return audit_launcher.start_audit_now(
                self.db_path,
                self.home,
                project_key=project_key,
                force=body.get("force") is True,
                replace_pending_report=body.get("replace_pending_report") is True,
                profile=_optional_text(body.get("profile")),
                checks=_optional_text(body.get("checks")),
                jsonl_path=self.dispatcher.jsonl_path,
                ensure=self.ensure,
                trigger=audit_launcher.API_TRIGGER,
            )
        except (RuntimeError, ValueError) as exc:
            raise ApiError(400, str(exc)) from exc

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        """``POST /jobs/<job_id>/cancel``: the same cancellation ``jobs cancel`` asks for.

        The document is ``jobs.cancel``'s, the one function the CLI, this route and the MCP tool
        ``agimaestro_cancel_job`` share (ADR 0018 §4): a job with no child is cancelled here, not by the runner, and
        its kind closes what the job owned now.
        """
        document = jobs.cancel(self.db_path, job_id, home=self.home)
        if document is None:
            raise ApiError(404, f"Unknown job '{job_id}'.")
        self._invalidate_alerts_cache()
        return document

    # --- the event stream --------------------------------------------------------------------------------------------

    def stream(
        self, write: Callable[[bytes], None], token: str | None = None, session: str | None = None
    ) -> None:
        """One server-sent event stream: each job state change and each new notification is one event.

        It polls the database every second on a short-lived connection, sends a ``: keep-alive`` comment every 15 s
        and ends after an hour, so the client reconnects. A client that goes away ends it at once, and so does a
        token that is rotated or deleted: the file is read again on every poll, and a stream whose token is no
        longer the one on disk ends (ADR 0015 §5). A cookie stream re-checks its session on every poll, so signing
        out, ``gui --logout-all`` and a password change end it at once (ADR 0018 §1).
        """
        deadline = time.monotonic() + STREAM_MAX_SECONDS
        states = self._job_states()
        last_notice = self._last_notification_id()
        next_keepalive = time.monotonic() + KEEPALIVE_SECONDS
        try:
            while not self._stopping.is_set() and time.monotonic() < deadline:
                time.sleep(POLL_SECONDS)
                if not self.stream_still_valid(token, session):
                    self.log_event("API_STREAM_TOKEN_REVOKED")
                    return
                current = self._job_states()
                for job_id, row in current.items():
                    if states.get(job_id, {}).get("state") != row.get("state"):
                        write(_sse("job", row))
                states = current
                for notice in self._notifications_after(last_notice):
                    write(_sse("notification", notice))
                    last_notice = max(last_notice, int(notice["notification_id"]))
                if time.monotonic() >= next_keepalive:
                    write(b": keep-alive\n\n")
                    next_keepalive = time.monotonic() + KEEPALIVE_SECONDS
        except OSError:
            # The client closed the connection: the stream is over, and nothing is left to answer.
            return
        except Exception as exc:  # noqa: BLE001 - a stream that fails ends; the client reconnects
            self.log_event("API_STREAM_FAILED", error=redaction.sanitize_exception(exc))
            return

    def stream_still_valid(self, token: str | None, session: str | None) -> bool:
        """Whether the credential a stream presented is still valid: the token on disk, or the session in memory."""
        if token is not None:
            return self.token_still_valid(token)
        if session is not None:
            return self.sessions.lookup(session) is not None
        return False

    def token_still_valid(self, token: str | None) -> bool:
        """Whether the token a stream presented is still the one on disk.

        A rotation or a deletion ends the stream: the file is the only authority, and a stream that outlived its
        token would keep sending job state and notifications to a client that is no longer allowed to see them.
        """
        current = read_token(self.home)
        if not current or not token:
            return False
        return hmac.compare_digest(str(token), current)

    def _job_states(self) -> dict[str, dict[str, Any]]:
        """Every job's state, on a short-lived connection that is never held across the sleep."""
        with connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT job_id, kind, project_key, state, step, updated_at FROM engine_jobs"
            ).fetchall()
        return {str(row["job_id"]): dict(row) for row in rows}

    def _last_notification_id(self) -> int:
        with connect(self.db_path) as conn:
            row = conn.execute("SELECT COALESCE(MAX(notification_id), 0) AS last FROM notification_outbox").fetchone()
        return int(row["last"] or 0) if row is not None else 0

    def _notifications_after(self, last_id: int) -> list[dict[str, Any]]:
        """The notifications newer than ``last_id``, oldest first, with their channel states (ADR 0015 §6)."""
        from agi_maestro import notifications

        with connect(self.db_path) as conn:
            rows = conn.execute(
                """SELECT * FROM notification_outbox WHERE notification_id > ?
                    ORDER BY notification_id ASC LIMIT 50""",
                (int(last_id),),
            ).fetchall()
        return [notifications.row_document(dict(row)) for row in rows]

    # --- internals ---------------------------------------------------------------------------------------------------

    def _run_row(self, run_id: str) -> dict[str, Any]:
        from agi_maestro.apply_policy import apply_candidates

        with connect(self.db_path) as conn:
            row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (str(run_id),)).fetchone()
            if row is None:
                raise ApiError(404, f"Unknown run '{run_id}'.")
            document = dict(row)
            # The run screen says whether the report was published into the audited repository, and why not
            # (ADR 0020 §6): the row the job wrote, or `None` when the run was never queued.
            publication = conn.execute(
                "SELECT * FROM report_publications WHERE run_id=?", (str(run_id),)
            ).fetchone()
            approval_row = conn.execute(
                "SELECT approval_id, status, expires_at, approved_finding_ids "
                "FROM execution_approvals "
                "WHERE run_id=? AND status='AUTHORIZED' AND execution_id IS NULL AND consumed_at IS NULL "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (str(run_id),),
            ).fetchone()
            # The run screen's Authorize button counts the whole run, not the page it has loaded (ADR 0018 §3): the
            # count is the authorization preview's own selection, so the button appears exactly when its dialog has
            # findings to show.
            active_apply_count = len(apply_candidates(conn, str(row["project_key"]), str(run_id)))
        document["report_publication"] = dict(publication) if publication is not None else None
        document["execution_approval"] = self._execution_approval_metadata(approval_row)
        document["active_apply_count"] = active_apply_count
        return document

    def _execution_approval_metadata(self, row: Any) -> dict[str, Any] | None:
        """Non-secret metadata for an active, unexpired run approval, or ``None`` (never includes ``approval_token``)."""
        if row is None:
            return None
        expires_raw = row["expires_at"]
        if expires_raw:
            try:
                expires_dt = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
                if expires_dt.tzinfo is None:
                    expires_dt = expires_dt.replace(tzinfo=timezone.utc)
                now = self.clock()
                if now.tzinfo is None:
                    now = now.replace(tzinfo=timezone.utc)
                if expires_dt <= now:
                    return None
            except ValueError:
                return None
        try:
            approved_ids = json.loads(row["approved_finding_ids"] or "[]")
            if not isinstance(approved_ids, list):
                approved_ids = []
        except (TypeError, ValueError):
            approved_ids = []
        return {
            "approval_id": str(row["approval_id"]),
            "status": str(row["status"]),
            "expires_at": str(expires_raw) if expires_raw else None,
            "approved_finding_ids": [str(item) for item in approved_ids],
        }


def _dispatcher(home: Path, db_path: Path) -> Any:
    """The MCP dispatcher the API answers from: the same handlers, with the execution tools off."""
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    return AuditorMCPDispatcher(db_path=db_path, app_home=home, allow_execution_tools=False)


def start_server(
    home: Path | str,
    db_path: Path | str,
    *,
    clock: Callable[[], Any] | None = None,
    log: Callable[..., None] | None = None,
    dispatcher: Any | None = None,
    ensure: Callable[..., Any] | None = None,
    autostart: Callable[[Path], dict[str, Any]] | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    ui_dir: Path | str | None = None,
    advisor_launch: Mapping[str, Any] | None = None,
    engine_control: Mapping[str, Any] | None = None,
) -> EngineApi:
    """Start the API in a thread and return it; ``.port`` is the port it bound (ADR 0015 §5)."""
    return EngineApi(
        home=home,
        db_path=db_path,
        clock=clock,
        log=log,
        dispatcher=dispatcher,
        ensure=ensure,
        autostart=autostart,
        host=host,
        port=port,
        ui_dir=ui_dir,
        advisor_launch=advisor_launch,
        engine_control=engine_control,
    ).start()


# --- the HTTP layer --------------------------------------------------------------------------------------------------

def _known_session(api: EngineApi, header: str | None) -> str | None:
    """The first ``agm_session`` value the Engine's store knows, or ``None`` (ADR 0018 §1).

    Cookies ignore ports, so another service on ``127.0.0.1`` can set ``agm_session=<junk>; Path=/ui`` and the browser
    sends it before the real one. The session is therefore the value the store knows, never simply the first one in
    the header: a junk cookie from another loopback service must not sign the owner out.
    """
    for value in gui_auth.cookie_values(header):
        if api.sessions.lookup(value) is not None:
            return value
    return None


class _DeadlineReader:
    """The request's input with one deadline for the request line, the headers and the body.

    Every read gets the time that is left, so a client that trickles one byte at a time cannot hold a connection
    past ``REQUEST_DEADLINE_SECONDS`` (ADR 0015 §5). A read past the deadline raises ``TimeoutError``, which
    ``BaseHTTPRequestHandler`` answers by closing the connection.

    Arming the socket once is not enough: ``BufferedReader.readline`` and ``read`` loop on ``recv`` with that fixed
    per-recv timeout, so a client that sends one byte every few seconds and never a newline stays far past the
    deadline. Both methods therefore loop here, arming the socket before every step, and each step is one raw read at
    most: ``peek`` for the buffered bytes of a line, ``read1`` for a body.
    """

    # The largest step of a body read: one raw read, so the deadline is re-armed often enough to matter.
    READ_CHUNK = 65536

    def __init__(self, stream: Any, connection: Any, deadline: float) -> None:
        self._stream = stream
        self._connection = connection
        self._deadline = float(deadline)

    def _arm(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the request deadline passed")
        self._connection.settimeout(remaining)

    def readline(self, size: int = -1) -> bytes:
        """One line, at most ``size`` bytes, with every step bounded by the time that is left.

        ``peek(1)`` does at most one raw read and answers what is buffered, so the newline is found without a second
        blocking read; ``read(n)`` then takes those bytes from the buffer without blocking. The loop stops at a
        newline, at ``size`` bytes or at EOF (``peek`` answers ``b""``).
        """
        chunks: list[bytes] = []
        total = 0
        while True:
            self._arm()
            buffered = self._stream.peek(1)
            if not buffered:
                break
            limit = len(buffered)
            if size >= 0:
                limit = min(limit, size - total)
                if limit <= 0:
                    break
            newline = buffered.find(b"\n")
            if 0 <= newline < limit:
                limit = newline + 1
            chunk = self._stream.read(limit)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if chunk.endswith(b"\n") or (size >= 0 and total >= size):
                break
        return b"".join(chunks)

    def read(self, size: int = -1) -> bytes:
        """``size`` bytes, or what is there at EOF, with every step bounded by the time that is left.

        Every caller passes an explicit length (the handler reads a body with its ``Content-Length``), so the
        unbounded form keeps the plain read: nothing in this module asks for it.
        """
        if size < 0:
            self._arm()
            return self._stream.read(size)
        chunks: list[bytes] = []
        total = 0
        while total < size:
            self._arm()
            chunk = self._stream.read1(min(size - total, self.READ_CHUNK))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._stream.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class _Server(ThreadingHTTPServer):
    """One thread per request, and the API context the handler reads."""

    daemon_threads = True
    allow_reuse_address = True
    # The stdlib's backlog of 5 is smaller than the connection cap: a burst of connections would be refused by the
    # kernel before the semaphore ever saw it.
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], api: EngineApi) -> None:
        self.api = api
        super().__init__(address, handler)


class _Handler(BaseHTTPRequestHandler):
    """One request: the hardening, then the token, then the route. Nothing else is answered."""

    server_version = "agi-maestro-engine"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_SECONDS
    # Whether this request is a `/ui/` one: `_dispatch` sets it, and `_send` reads it for ADR 0018 §1's headers.
    _ui_request = False

    # --- the methods -------------------------------------------------------------------------------------------------

    def __getattr__(self, name: str) -> Any:
        """Every method reaches the dispatcher: an unknown verb is a 405, not the stdlib's HTML 501.

        ``BaseHTTPRequestHandler`` looks up ``do_<METHOD>`` and answers 501 when it is missing. This makes every such
        lookup succeed, so ``TRACE``, ``CONNECT`` and a custom verb all go through ``_dispatch`` and get the same
        hardening headers, the same log line and the same 405 (ADR 0015 §5).
        """
        if name.startswith("do_"):
            return self._method
        raise AttributeError(name)

    def _method(self) -> None:
        """One request of whatever method the client named."""
        self._dispatch(str(self.command))

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - the base class's signature
        """The Engine's own log line is the only record; the stdlib's stderr line is suppressed."""
        return

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """The stdlib's HTML error page is never sent: a malformed request gets the same JSON as any refusal."""
        try:
            short, long = self.responses[code]
        except KeyError:
            short, long = "???", "???"
        if message is None:
            message = short
        if explain is None:
            explain = long
        self.log_error("code %d, message %s", code, message)
        # A malformed request line leaves the stdlib at HTTP/0.9, which would omit the status line: this listener
        # always answers HTTP/1.1, and closes the connection after the answer.
        self.request_version = self.protocol_version
        self._send_json(int(code), {"error": str(message), "status": int(code)})

    # --- one connection ----------------------------------------------------------------------------------------------

    def handle(self) -> None:
        """One connection: a slot of the cap, one deadline for the request, then the request itself."""
        api = self.server.api
        # The stdlib sets these in `parse_request`; a connection refused before it still answers with a status line.
        self.request_version = self.protocol_version
        self.command = ""
        self.requestline = ""  # read by the access log of a refusal that is sent before `parse_request`
        self.path = ""
        self.rfile = _DeadlineReader(
            self.rfile, self.connection, time.monotonic() + REQUEST_DEADLINE_SECONDS
        )
        if not api.acquire_connection():
            # The request line and the headers are read before the refusal, so the client's request is consumed and
            # the 503 reaches it instead of being lost to a reset.
            self._drain_request_head()
            self._send_json(
                503, {"error": f"At most {MAX_CONNECTIONS} connections are served at once.", "status": 503}
            )
            return
        try:
            super().handle()
        finally:
            api.release_connection()

    def _drain_request_head(self) -> None:
        """Read the request line and the headers of a connection that is refused, and nothing else."""
        try:
            self.rfile.readline(65537)
            while True:
                line = self.rfile.readline(65537)
                if line in (b"\r\n", b"\n", b""):
                    return
        except (TimeoutError, OSError):
            return

    # --- one request -------------------------------------------------------------------------------------------------

    def _dispatch(self, method: str) -> None:
        started = time.monotonic()
        target = str(self.path or "")
        path = _origin_form_path(target)
        # Every answer of a `/ui/` request carries ADR 0018 §1's headers, the refusals included: `_send` reads this.
        self._ui_request = path is not None and (path == UI_PREFIX or path.startswith(UI_PREFIX + "/"))
        logged = path if path is not None else target.split("?", 1)[0][:200]
        status = 500
        try:
            if path is None:
                raise ApiError(400, "The request target must be an origin-form path.")
            status = self._handle(method, path, urlsplit(target).query)
        except ApiError as exc:
            status = exc.status
            self._send_json(
                exc.status,
                exc.payload if exc.payload is not None else {"error": exc.message, "status": exc.status},
            )
        except TimeoutError:
            # The request deadline passed mid-body: the connection is closed and there is nothing to answer.
            status = 408
            self.close_connection = True
        except Exception as exc:  # noqa: BLE001 - one request never takes the listener down
            status = 500
            self._send_json(500, {"error": "internal error", "status": 500})
            self.server.api.log_event("API_REQUEST_FAILED", path=logged, error=redaction.sanitize_exception(exc))
        finally:
            self.server.api.log_request(method, logged, status, started)

    def _handle(self, method: str, path: str, query_text: str) -> int:
        api = self.server.api
        # The hardening comes before authentication (ADR 0015 §5), and the Host check is unconditional: `/ui/`
        # included (ADR 0018 §1).
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return self._refuse(400, "Exactly one Host header is required.")
        if not api.host_allowed(hosts[0]):
            return self._refuse(421, "The Host header must be 127.0.0.1 or localhost on this port.")
        origin = self.headers.get("Origin")
        if origin is not None and not api.same_origin(origin):
            # ADR 0018 §1's amendment: only the exact same-origin value may travel, and only with a session cookie. The
            # small body such a request brings is dropped first: an answer sent over unread bytes ends in a connection
            # reset on Windows, and the client then never sees the refusal.
            self._discard_body(_content_length(self.headers.get("Content-Length")))
            return self._refuse(403, "A request carrying a foreign Origin header is refused.")
        if method not in ("GET", "POST"):
            return self._refuse(405, "Only GET and POST are allowed.")
        if path == UI_PREFIX or path.startswith(UI_PREFIX + "/"):
            return self._handle_ui(method, path, query_text, origin)
        return self._handle_api(method, path, query_text, origin)

    def _handle_api(self, method: str, path: str, query_text: str, origin: str | None) -> int:
        """One `/api/v1` request: the token or a GUI session, then the body, then the route."""
        api = self.server.api
        if _query_carries_token(query_text):
            # A token is accepted only in the Authorization header, whatever else authenticates the request.
            return self._refuse(401, "A token is accepted only in the Authorization header.", authenticate=True)
        # The token comes before the body: an unauthenticated client never makes the Engine read a byte of it.
        presented = _bearer_token(self.headers.get("Authorization"))
        bearer = api.authenticated(self.headers.get("Authorization"), query_text)
        session = _known_session(api, self.headers.get("Cookie"))
        signed_in = session is not None
        if origin is not None:
            # A bearer-token request with any Origin stays refused. A cookie-authenticated GET may carry the exact
            # same-origin value; a cookie-authenticated POST also needs the custom header (ADR 0018 §1).
            if bearer or not signed_in:
                return self._refuse(403, "A request carrying an Origin header is refused.")
            if method != "GET" and self.headers.get("X-AGI-Maestro") != "1":
                return self._refuse(403, "A GUI request must carry X-AGI-Maestro: 1.")
        if not bearer and not signed_in:
            return self._refuse(401, "A valid bearer token is required.", authenticate=True)
        if method == "POST" and not bearer:
            # The two actions of `/api/v1` stay bearer-only in this part: a session never reaches them.
            self._discard_body(_content_length(self.headers.get("Content-Length")))
            return self._refuse(403, "The API's actions are bearer-only.")
        body = b""
        if method == "POST":
            length = _content_length(self.headers.get("Content-Length"))
            if not _is_json_content_type(self.headers.get("Content-Type")):
                # The body is read and dropped before the refusal, so the client gets the 415 instead of a reset.
                self._discard_body(length)
                return self._refuse(415, "A POST must be Content-Type: application/json.")
            if length is None:
                return self._refuse(411, "A POST needs a Content-Length.")
            if length > MAX_BODY_BYTES:
                return self._refuse(413, f"The body is limited to {MAX_BODY_BYTES} bytes.")
            body = self.rfile.read(length) if length else b""
            if len(body) > MAX_BODY_BYTES:
                return self._refuse(413, f"The body is limited to {MAX_BODY_BYTES} bytes.")
        # The request is read: the response gets the socket timeout back, so a slow reader is bounded by it.
        self._restore_timeout()
        if not (path == API_PREFIX or path.startswith(API_PREFIX + "/")):
            return self._refuse(404, "Unknown path.")
        return self._route(
            method,
            path[len(API_PREFIX):],
            parse_qs(query_text, keep_blank_values=True),
            body,
            # A bearer that did not authenticate is not a credential: the stream gets `None` and checks only the
            # session, so an invalid header never ends a cookie stream at its first poll.
            presented if bearer else None,
            session if signed_in else None,
        )

    def _handle_ui(self, method: str, path: str, query_text: str, origin: str | None) -> int:
        """One `/ui/` request: the GUI's JSON routes under `/ui/api/`, and its static files everywhere else."""
        if path == UI_API_PREFIX or path.startswith(UI_API_PREFIX + "/"):
            return self._handle_ui_api(method, path, query_text, origin)
        return self._serve_ui(method, path)

    def _handle_ui_api(self, method: str, path: str, query_text: str, origin: str | None) -> int:
        """One `/ui/api` request: the same-origin rule, then the body, then the route (ADR 0018 §1, §3)."""
        api = self.server.api
        length = _content_length(self.headers.get("Content-Length"))
        if method != "GET":
            # Every non-GET needs the exact same-origin Origin and the custom header, or it is refused before the
            # body is read: a page on another origin cannot act, and neither can a plain form post.
            if origin is None or not api.same_origin(origin):
                self._discard_body(length)
                return self._refuse(403, "A GUI request must carry the exact same-origin Origin header.")
            if self.headers.get("X-AGI-Maestro") != "1":
                self._discard_body(length)
                return self._refuse(403, "A GUI request must carry X-AGI-Maestro: 1.")
        body = b""
        if method == "POST":
            if not _is_json_content_type(self.headers.get("Content-Type")):
                self._discard_body(length)
                return self._refuse(415, "A POST must be Content-Type: application/json.")
            if length is None:
                return self._refuse(411, "A POST needs a Content-Length.")
            limit = (
                MAX_UI_DECISION_BODY_BYTES
                if path.startswith(UI_API_PREFIX + "/decisions/")
                or path.startswith(UI_API_PREFIX + "/ops/")
                else MAX_UI_BODY_BYTES
            )
            if length > limit:
                return self._refuse(413, f"The body is limited to {limit} bytes.")
            body = self.rfile.read(length) if length else b""
            if len(body) > limit:
                return self._refuse(413, f"The body is limited to {limit} bytes.")
        self._restore_timeout()
        rest = path[len(UI_API_PREFIX):]
        parts = [unquote(part) for part in rest.strip("/").split("/") if part]
        session = _known_session(api, self.headers.get("Cookie"))
        if method == "GET":
            if parts == ["state"]:
                return self._send_json(200, api.gui_state(session))
            if parts == ["projects", "discover"]:
                # `discover-projects` as a read (ADR 0019 §2.6): the terminal command's own list, marked with the
                # projects that are already registered. A GUI session only, and never under `/api/v1`.
                return self._send_json(200, api.projects_discover(session))
            if parts == ["folders"]:
                # The GUI's own picker: the folders of one directory, for when the operating system has no
                # window to offer. A GUI session only, and never under `/api/v1`.
                return self._send_json(
                    200,
                    api.folders_document(
                        _text_param(parse_qs(query_text, keep_blank_values=True), "path"), session
                    ),
                )
            if parts == ["folders", "describe"]:
                # What the program sees at the path the owner is typing: a repository, a branch, a key.
                return self._send_json(
                    200,
                    api.folder_describe(
                        _text_param(parse_qs(query_text, keep_blank_values=True), "path"), session
                    ),
                )
            if parts == ["upkeep"]:
                # The Upkeep screen's document (ADR 0025 §6): the same one `/api/v1/upkeep` answers, and a GUI
                # session only, exactly as for every other `/ui/api` read.
                api.require_session(session)
                return self._send_json(
                    200,
                    api.upkeep_document(
                        limit=_int_param(
                            parse_qs(query_text, keep_blank_values=True), "limit", DEFAULT_LIMIT,
                            minimum=1, maximum=MAX_LIMIT,
                        )
                    ),
                )
            if parts == ["advisor", "state"]:
                return self._send_json(200, api.advisor_state(session))
            if parts == ["advisor", "conversations"]:
                return self._send_json(200, api.advisor_conversations(session))
            if len(parts) == 3 and parts[:2] == ["advisor", "conversations"]:
                return self._send_json(200, api.advisor_conversation(parts[2], session))
            if parts == ["advisor", "proposals"]:
                # The advisor's cards (ADR 0018 §4): `conversation` limits them to one panel conversation.
                return self._send_json(
                    200,
                    api.advisor_proposals(
                        _text_param(parse_qs(query_text, keep_blank_values=True), "conversation"), session
                    ),
                )
            if parts == ["advisor", "permissions"]:
                # The advisor's permission cards (ADR 0019 §3.3): `turn` limits them to one panel turn, and without
                # it the answer is every waiting card.
                return self._send_json(
                    200,
                    api.advisor_permission_requests(
                        _text_param(parse_qs(query_text, keep_blank_values=True), "turn"), session
                    ),
                )
            if len(parts) == 4 and parts[:2] == ["advisor", "turns"] and parts[3] == "stream":
                return self._panel_stream(parts[2], session)
        if method == "POST":
            if parts == ["password"]:
                return self._gui_set_password(_parse_body(body))
            if parts == ["session"]:
                return self._gui_sign_in(_parse_body(body))
            if parts == ["logout"]:
                return self._gui_sign_out(session)
            if parts == ["elevate"]:
                # The elevation window of ADR 0019 §2.2: the password, and ten minutes for this session.
                return self._gui_elevate(_parse_body(body), session)
            if parts == ["password", "change"]:
                return self._gui_change_password(_parse_body(body), session)
            if parts == ["decisions", "preview"]:
                # The confirmation's own document (ADR 0018 §3): what will happen, and the token that pins it.
                return self._send_json(200, api.decisions_preview(_parse_body(body), session))
            if parts == ["decisions", "commit"]:
                return self._gui_commit(_parse_body(body), session)
            if parts == ["ops", "preview"]:
                # The operation framework's preview (ADR 0019 §2.7): the same mechanics, the same registry and the
                # same answer as `/ui/api/decisions/preview`, which stays as its alias.
                return self._send_json(200, api.decisions_preview(_parse_body(body), session))
            if parts == ["ops", "commit"]:
                return self._gui_commit(_parse_body(body), session)
            if parts == ["usage", "quota-refresh"]:
                # The Usage screen's refresh button (ADR 0016 §2): re-read the quotas now, then reload the document.
                # A GUI session only, and never under `/api/v1`: the bearer token reaches no `/ui/api` route.
                return self._send_json(200, api.usage_quota_refresh(session))
            if parts == ["folders", "pick"]:
                # The operating system's own folder window: a child process on the Engine's machine, one at a
                # time, and this thread waits for it so every other request is still served.
                return self._send_json(200, api.folders_pick(_parse_body(body), session))
            if parts == ["advisor", "conversations"]:
                return self._send_json(201, api.advisor_create_conversation(_parse_body(body), session))
            if len(parts) == 4 and parts[:2] == ["advisor", "conversations"]:
                if parts[3] == "rename":
                    return self._send_json(
                        200, api.advisor_rename_conversation(parts[2], _parse_body(body), session)
                    )
                if parts[3] == "delete":
                    return self._send_json(200, api.advisor_delete_conversation(parts[2], session))
                if parts[3] == "turns":
                    return self._send_json(
                        202, api.advisor_start_turn(parts[2], _parse_body(body), session)
                    )
            if len(parts) == 4 and parts[:2] == ["advisor", "turns"] and parts[3] == "stop":
                return self._send_json(200, api.advisor_stop_turn(parts[2], session))
            if len(parts) == 4 and parts[:2] == ["advisor", "proposals"] and parts[3] == "dismiss":
                return self._send_json(200, api.advisor_dismiss_proposal(parts[2], session))
            if len(parts) == 4 and parts[:2] == ["advisor", "permissions"] and parts[3] == "answer":
                # Answering a permission card (ADR 0019 §3.3): the window or the password, and the card's nonce.
                return self._send_json(
                    200, api.advisor_answer_permission(parts[2], _parse_body(body), session)
                )
            if len(parts) == 3 and parts[0] == "alerts":
                # The bell's two actions (ADR 0018 §2): a dismissal is stored per alert id, and an alert whose facts
                # change gets a new id, so it shows again on its own.
                if parts[2] == "dismiss":
                    return self._send_json(200, api.alerts_dismiss(parts[1], session))
                if parts[2] == "restore":
                    return self._send_json(200, api.alerts_restore(parts[1], session))
        return self._refuse(404, "Unknown path.")

    def _gui_set_password(self, body: Mapping[str, Any]) -> int:
        """``POST /ui/api/password``: the first visit's screen, and the cookie that signs it in.

        The body carries the password and the one-time ``setup_token`` the GUI kept from the URL's fragment; the
        token is checked before the rules, so a caller without it learns nothing about the password (ADR 0018 §1).
        """
        password = body.get("password")
        if not isinstance(password, str) or not password:
            raise ApiError(400, "password is required.")
        value = self.server.api.gui_set_password(password, body.get("setup_token"))
        return self._send_json(
            200, self.server.api.gui_state(value), headers={"Set-Cookie": gui_auth.cookie_header(value)}
        )

    def _gui_sign_in(self, body: Mapping[str, Any]) -> int:
        """``POST /ui/api/session``: a correct password gives the session cookie."""
        password = body.get("password")
        if not isinstance(password, str) or not password:
            raise ApiError(400, "password is required.")
        value = self.server.api.gui_sign_in(password)
        return self._send_json(
            200, self.server.api.gui_state(value), headers={"Set-Cookie": gui_auth.cookie_header(value)}
        )

    def _gui_sign_out(self, session: str | None) -> int:
        """``POST /ui/api/logout``: end this session and clear the cookie."""
        self.server.api.gui_sign_out(session)
        return self._send_json(200, {"signed_in": False}, headers={"Set-Cookie": gui_auth.clear_cookie_header()})

    def _gui_change_password(self, body: Mapping[str, Any], session: str | None) -> int:
        """``POST /ui/api/password/change``: the current password, the new one, and a fresh cookie for this client."""
        current = body.get("current")
        new = body.get("new")
        if not isinstance(current, str) or not current or not isinstance(new, str) or not new:
            raise ApiError(400, "current and new are required.")
        value = self.server.api.gui_change_password(current, new, session)
        return self._send_json(
            200, self.server.api.gui_state(value), headers={"Set-Cookie": gui_auth.cookie_header(value)}
        )

    def _gui_elevate(self, body: Mapping[str, Any], session: str | None) -> int:
        """``POST /ui/api/elevate``: the password opens this session's ten-minute window (ADR 0019 §2.2)."""
        password = body.get("password")
        if not isinstance(password, str) or not password:
            raise ApiError(400, "password is required.")
        return self._send_json(200, self.server.api.gui_elevate(password, session))

    def _gui_commit(self, body: Mapping[str, Any], session: str | None) -> int:
        """``POST /ui/api/decisions/commit`` and its alias ``/ui/api/ops/commit``.

        The answer is the family and its result; a family that ended every session (``gui.logout_all``) also answers
        the fresh cookie value this browser is signed in with, so the client keeps its session (ADR 0019 §2.1).
        """
        answer = self.server.api.decisions_commit(body, session)
        value = answer.pop("session", None)
        headers = {"Set-Cookie": gui_auth.cookie_header(value)} if value else None
        return self._send_json(200, answer, headers=headers)

    def _serve_ui(self, method: str, path: str) -> int:
        """One static file of the GUI: inside the packaged directory only, with the headers of ADR 0018 §1."""
        api = self.server.api
        if method != "GET":
            return self._ui_json(405, "Only GET is allowed for the GUI's files.")
        relative = path[len(UI_PREFIX):]
        if not relative.startswith("/"):
            # `/ui` is not a route: the page is `/ui/`, which is what the CLI and the launcher open.
            return self._ui_json(404, "Unknown path.")
        relative = relative[1:]
        parts = relative.split("/") if relative else []
        if parts and parts[-1] == "":
            parts = parts[:-1]
        parts = [unquote(part) for part in parts]
        if any(part in ("", ".", "..") or "\\" in part or ":" in part or "\x00" in part for part in parts):
            return self._ui_json(404, "Unknown path.")
        if not parts or "." not in parts[-1]:
            # `/ui/` and every client-side route answer the page; its own script and style have extensions.
            parts = ["index.html"]
        try:
            root = api.ui_dir.resolve()
        except OSError:
            return self._ui_json(404, "Unknown path.")
        candidate = root.joinpath(*parts)
        if candidate.is_symlink():
            return self._ui_json(404, "Unknown path.")
        try:
            resolved = candidate.resolve()
        except OSError:
            return self._ui_json(404, "Unknown path.")
        if not resolved.is_relative_to(root) or not resolved.is_file():
            return self._ui_json(404, "Unknown path.")
        content_type = UI_MIME_TYPES.get(resolved.suffix.lower())
        if content_type is None:
            return self._ui_json(404, "Unknown path.")
        try:
            body = resolved.read_bytes()
        except OSError:
            return self._ui_json(404, "Unknown path.")
        return self._send_ui(200, body, content_type)

    def _ui_json(self, status: int, message: str) -> int:
        """A refusal under `/ui/`: JSON, and the same headers as every other `/ui/` answer."""
        body = json.dumps({"error": message, "status": status}, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return self._send_ui(status, body, "application/json; charset=utf-8")

    def _send_ui(self, status: int, body: bytes, content_type: str) -> int:
        """One `/ui/` answer: `_send` adds ADR 0018 §1's headers to every answer of a `/ui/` request."""
        self._send(status, body, content_type, None)
        return status

    def _restore_timeout(self) -> None:
        """The response phase keeps the socket timeout the class documents, not the request's remaining budget."""
        try:
            self.connection.settimeout(SOCKET_TIMEOUT_SECONDS)
        except OSError:
            pass

    def _discard_body(self, length: int | None) -> None:
        """Read and drop a body the request will not use, so the answer is not lost to a connection reset.

        Only a body the limit already allows is read: a declared length over ``MAX_BODY_BYTES`` is never drained.
        """
        if length is None or length <= 0 or length > MAX_BODY_BYTES:
            return
        try:
            self.rfile.read(length)
        except (TimeoutError, OSError):
            return

    def _route(
        self,
        method: str,
        rest: str,
        query: dict[str, list[str]],
        body: bytes,
        token: str | None,
        session: str | None = None,
    ) -> int:
        api = self.server.api
        parts = [unquote(part) for part in rest.strip("/").split("/") if part]
        if method == "GET":
            if parts == ["status"]:
                return self._send_json(200, api.status_document())
            if parts == ["projects"]:
                return self._send_json(200, api.projects_document())
            if len(parts) == 3 and parts[0] == "projects" and parts[2] == "settings":
                # A project's settings (ADR 0018 §2): read-only, the same document the CLI and the MCP tool build.
                return self._send_json(200, api.project_settings_document(parts[1]))
            if parts == ["runs"]:
                return self._send_json(
                    200,
                    api.runs_document(
                        project_key=_text_param(query, "project"),
                        limit=_int_param(query, "limit", DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT),
                    ),
                )
            if len(parts) == 2 and parts[0] == "runs":
                return self._send_json(200, api.run_document(parts[1]))
            if parts == ["findings"]:
                run_id = _text_param(query, "run_id")
                if not run_id:
                    raise ApiError(400, "run_id is required.")
                return self._send_json(
                    200,
                    api.findings_document(
                        run_id,
                        limit=_int_param(query, "limit", DEFAULT_LIMIT, minimum=1, maximum=FINDINGS_MAX_LIMIT),
                        offset=_int_param(query, "offset", 0, minimum=0, maximum=1_000_000),
                    ),
                )
            if len(parts) == 2 and parts[0] == "findings":
                # One finding's page (ADR 0018 §2): its evidence, history, merges, repairs and rechecks.
                return self._send_json(200, api.finding_document(parts[1]))
            if len(parts) == 2 and parts[0] == "reports":
                return self._send_text(200, api.report_text(parts[1]), "text/markdown; charset=utf-8")
            if len(parts) == 3 and parts[0] == "reports" and parts[2] == "sarif":
                return self._send_json(
                    200,
                    api.sarif_document(parts[1], include_advisories=_bool_param(query, "include_advisories")),
                )
            if parts == ["jobs"]:
                return self._send_json(
                    200,
                    api.jobs_document(
                        state=_text_param(query, "state"),
                        kind=_text_param(query, "kind"),
                        project_key=_text_param(query, "project"),
                        limit=_int_param(query, "limit", DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT),
                    ),
                )
            if len(parts) == 2 and parts[0] == "jobs":
                return self._send_json(200, api.job_document(parts[1]))
            if parts == ["schedules"]:
                return self._send_json(200, api.schedules_document())
            if parts == ["notifications"]:
                return self._send_json(200, api.notifications_document())
            if parts == ["notifications", "webhook"]:
                # Whether the webhook channel is configured, by its scheme and host only (ADR 0019 §2.4): never the
                # address's path, its query, a masked address or the secrets file's path.
                return self._send_json(200, api.webhook_document())
            if parts == ["agents"]:
                return self._send_json(200, api.agents_document())
            if parts == ["models"]:
                return self._send_json(200, api.models_document())
            if parts == ["usage"]:
                return self._send_json(
                    200,
                    api.usage_document(
                        period=_text_param(query, "period"),
                        group_by=_text_param(query, "by"),
                    ),
                )
            if parts == ["context"]:
                # The runtime context (ADR 0017 §1): read-only, the same document the CLI and the MCP tool build.
                return self._send_json(
                    200, api.context_document(project_key=_text_param(query, "project"))
                )
            if parts == ["apply-policy"]:
                # The APPLY auto-approval policy (ADR 0019 §2.6): read-only, the document `apply-policy show` prints.
                return self._send_json(
                    200, api.apply_policy_document(project_key=_text_param(query, "project"))
                )
            if parts == ["runtime", "sources"]:
                # The runtime log sources (ADR 0016 §3, ADR 0019 §2.1): read-only, never a raw spec.
                project_key = _text_param(query, "project")
                if not project_key:
                    raise ApiError(400, "project is required.")
                return self._send_json(200, api.runtime_sources_document(project_key))
            if parts == ["mcp", "clients"]:
                # The registered MCP clients (ADR 0019 §2.1): read-only, never a token or its hash.
                return self._send_json(200, api.mcp_clients_document())
            if parts == ["benchmarks"]:
                # The benchmarks (ADR 0017 §3): read-only, the same document the CLI and the MCP tool build.
                return self._send_json(
                    200, api.benchmarks_document(project_key=_text_param(query, "project"))
                )
            if parts == ["learning", "rules"]:
                # The learning rules (ADR 0016 §5): read-only, the same document the CLI and the MCP tool build.
                return self._send_json(
                    200, api.learning_rules_document(project_key=_text_param(query, "project"))
                )
            if parts == ["tools"]:
                # The pinned tools (ADR 0018 §2): read-only, the same document `tools status` prints.
                return self._send_json(200, api.tools_document())
            if parts == ["settings"]:
                # The effective configuration (ADR 0018 §2): the explicit allow-list, never the whole file.
                return self._send_json(200, api.settings_document())
            if parts == ["alerts"]:
                # The program's warnings and errors with their remedies (ADR 0018 §2): read-only, the same document
                # the MCP tool `agimaestro_alerts` returns and the GUI's bell lists.
                return self._send_json(200, api.alerts_document())
            if parts == ["upkeep"]:
                # What the program did by itself (ADR 0025 §6): read-only, and the same document the GUI's Upkeep
                # screen answers under `/ui/api/upkeep` and `agimaestro upkeep --json` prints.
                return self._send_json(
                    200,
                    api.upkeep_document(
                        limit=_int_param(query, "limit", DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT)
                    ),
                )
            if parts == ["events"]:
                return self._stream(token, session)
        if method == "POST":
            if parts == ["jobs"]:
                return self._send_json(200, api.create_job(_parse_body(body)))
            if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "cancel":
                return self._send_json(200, api.cancel_job(parts[1]))
        return self._refuse(404, "Unknown path.")

    # --- the event stream --------------------------------------------------------------------------------------------

    def _panel_stream(self, turn_id: str, session: str | None) -> int:
        """``GET /ui/api/advisor/turns/<id>/stream``: one panel turn's events, read with ``fetch`` (ADR 0018 §4).

        The turn is resolved before the headers are sent, so an unknown id is the same JSON 404 as every other
        refusal; a finished turn answers its answer, its tools and its ``done`` at once, and a running one replays
        every ``delta`` and ``tool`` event so far, then the live ones, then ``done``, with a ``: keepalive`` comment
        every 15 s. The session is re-checked on every poll, so signing out ends the stream.
        """
        api = self.server.api
        api.require_session(session)
        source = api.advisor_turn_source(turn_id)
        if not api.acquire_stream():
            return self._refuse(503, f"At most {MAX_STREAMS} event streams run at once.")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            for name, value in self._ui_headers().items():
                self.send_header(name, value)
            self.end_headers()
            self.close_connection = True
            api.stream_advisor_turn(self.wfile.write, source, session)
        finally:
            api.release_stream()
        return 200

    def _stream(self, token: str | None, session: str | None = None) -> int:
        api = self.server.api
        if not api.acquire_stream():
            return self._refuse(503, f"At most {MAX_STREAMS} event streams run at once.")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            api.stream(self.wfile.write, token, session)
        finally:
            api.release_stream()
        return 200

    # --- the answers -------------------------------------------------------------------------------------------------

    def _refuse(self, status: int, message: str, *, authenticate: bool = False) -> int:
        headers = {"WWW-Authenticate": "Bearer"} if authenticate else None
        return self._send_json(status, {"error": message, "status": status}, headers=headers)

    def _send_json(self, status: int, payload: Any, *, headers: Mapping[str, str] | None = None) -> int:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", headers)
        return status

    def _send_text(self, status: int, text: str, content_type: str) -> int:
        self._send(status, str(text).encode("utf-8"), content_type, None)
        return status

    def _ui_headers(self, headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """The headers of one answer: a `/ui/` request adds ADR 0018 §1's set, and its own headers win.

        This is the one place the GUI's headers are added, so a static file, a `/ui/api` JSON answer and a refusal
        all carry them (ADR 0018 §1).
        """
        merged = dict(UI_HEADERS) if self._ui_request else {}
        merged.update(headers or {})
        return merged

    def _send(
        self, status: int, body: bytes, content_type: str, headers: Mapping[str, str] | None
    ) -> None:
        """One response: no-store, nosniff, a length, and the connection closed after it."""
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            for name, value in self._ui_headers(headers).items():
                self.send_header(name, value)
            self.end_headers()
            self.close_connection = True
            if getattr(self, "command", None) != "HEAD":
                self.wfile.write(body)
        except OSError:
            # The client went away before the answer: nothing is left to write, and nothing to report.
            self.close_connection = True
