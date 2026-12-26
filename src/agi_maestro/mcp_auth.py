"""MCP client registration and token authentication (ADR 0013 §4, ADR 0007 §5).

Every MCP client the user confirms gets a row in ``mcp_clients`` and a random token. Only the token's SHA-256 is
stored, so a copy of the database does not hand out access. The server reads the token once per stdio session from
``AGI_MAESTRO_MCP_TOKEN`` and calls :func:`authenticate`; a missing, unknown, revoked or expired token gets no tools.

The token is never logged, echoed or listed: :func:`list_clients` returns the public columns only, and the CLI prints
the token once, for the ``generic`` client whose configuration the user copies by hand.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agi_maestro import paths
from agi_maestro.db import connect

# The environment variable a client's MCP configuration carries the token in (ADR 0013 §4).
ENV_TOKEN = "AGI_MAESTRO_MCP_TOKEN"
TOKEN_PREFIX = "agm_"
# The kind of the short-lived token one GUI panel turn gives the advisor (ADR 0018 §4). A session authenticated with
# it gets an allow-list of tools: every read tool, starting an audit and cancelling a job, and nothing else.
PANEL_KIND = "advisor-panel"
# The kind of the short-lived token one GUI panel turn gives the advisor when the turn asks with permission cards
# (ADR 0019 §3.3). It is the panel's allow-list plus the CLI's permission tool, and only this kind may call that tool:
# a Read or Full turn, and every Codex turn, carries `PANEL_KIND` and can never plant a card.
PANEL_CARD_KIND = "advisor-panel-cards"
# Every kind a row may hold. `advisor-session` is reserved for the short-lived token `chat` and `ask` give the advisor,
# `advisor-panel` for the one a panel turn gives it, and `advisor-panel-cards` for the one a card-enabled acting turn
# gives it. `vibe` and `agy` are the advisor CLIs that attach a server only through their own registration (ADR 0013
# §2).
CLIENT_KINDS: tuple[str, ...] = (
    "antigravity", "claude-code", "codex", "vibe", "agy", "generic", "advisor-session", PANEL_KIND, PANEL_CARD_KIND,
)
# The kinds `agimaestro mcp register --client` accepts: the ones it can write a configuration for.
REGISTERABLE_KINDS: tuple[str, ...] = ("antigravity", "claude-code", "codex", "vibe", "agy", "generic")
DEFAULT_CLIENT_NAME = "agi-maestro"
# The columns `mcp list` and every other reader may see. `token_hash` is deliberately absent.
PUBLIC_COLUMNS: tuple[str, ...] = (
    "client_id",
    "name",
    "kind",
    "created_at",
    "last_used_at",
    "expires_at",
    "revoked_at",
)


def hash_token(token: str) -> str:
    """The stored form of a token: its hex SHA-256. The token itself is never written anywhere."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def server_environment(app_home: Path, token: str | None = None) -> dict[str, str]:
    """The environment of the program's MCP server entry: the data directory, the configuration, the import path and
    the token.

    One definition for every writer of a client configuration (``mcp register`` and the advisor's own launch), so a
    registered client and the advisor reach the same installation. The database and the configuration file are named
    too, also when they are the default ones: the client may run inside the environment of ANOTHER installation, and a
    variable the entry does not set is inherited from there (ADR 0026 §1).
    """
    home = Path(app_home)
    child = paths.child_environment({}, home=home)
    env = {
        paths.ENV_HOME: child[paths.ENV_HOME],
        paths.ENV_DB: str(paths.database_path(home)),
        paths.ENV_CONFIG: str(paths.config_path()),
        paths.PYTHONPATH: child[paths.PYTHONPATH],
    }
    if token:
        env[ENV_TOKEN] = token
    return env


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _parse_timestamp(value: str | None) -> datetime | None:
    """An ISO timestamp, or SQLite's ``CURRENT_TIMESTAMP`` form; ``None`` when absent or unreadable."""
    if not value:
        return None
    text = str(value).strip()
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _new_client_id(moment: datetime) -> str:
    return f"MCPC-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def _normalize_expiry(expires_at: datetime | str | None) -> str | None:
    if expires_at is None:
        return None
    if isinstance(expires_at, datetime):
        return _iso(expires_at)
    parsed = _parse_timestamp(str(expires_at))
    if parsed is None:
        raise ValueError(f"expires_at is not a timestamp: {expires_at!r}")
    return _iso(parsed)


def issue_token(
    db_path: Path,
    *,
    name: str,
    kind: str,
    expires_at: datetime | str | None = None,
) -> tuple[str, str]:
    """Register a client and return ``(client_id, token)``; only the token's hash is stored.

    Registering a name that is already active rotates it: the old row is revoked first, so exactly one row per name is
    active at a time and the previous token stops working immediately.
    """
    client_name = str(name or "").strip()
    if not client_name:
        raise ValueError("An MCP client needs a name.")
    if kind not in CLIENT_KINDS:
        raise ValueError(f"Unknown MCP client kind {kind!r}; expected one of {', '.join(CLIENT_KINDS)}.")
    now = _utc_now()
    client_id = _new_client_id(now)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    with connect(Path(db_path)) as conn:
        conn.execute(
            "UPDATE mcp_clients SET revoked_at=? WHERE name=? AND revoked_at IS NULL",
            (_iso(now), client_name),
        )
        conn.execute(
            """INSERT INTO mcp_clients(client_id, name, kind, token_hash, created_at, expires_at)
               VALUES(?, ?, ?, ?, ?, ?)""",
            (client_id, client_name, kind, hash_token(token), _iso(now), _normalize_expiry(expires_at)),
        )
    return client_id, token


def authenticate(db_path: Path, token: str | None) -> dict[str, Any] | None:
    """The client row a token belongs to, or ``None`` when it is missing, unknown, revoked or expired.

    The lookup is by hash; the stored hash is then compared with :func:`hmac.compare_digest` so a wrong token never
    short-circuits on the first differing byte. A valid token updates ``last_used_at``.
    """
    if not token or not isinstance(token, str):
        return None
    digest = hash_token(token)
    now = _utc_now()
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM mcp_clients WHERE token_hash=?", (digest,)).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(str(row["token_hash"]), digest):
            return None
        if row["revoked_at"]:
            return None
        if row["expires_at"]:
            expires = _parse_timestamp(row["expires_at"])
            if expires is None or expires <= now:
                return None  # an unreadable expiry fails closed: it never grants lasting access
        conn.execute("UPDATE mcp_clients SET last_used_at=? WHERE client_id=?", (_iso(now), row["client_id"]))
        client = {column: row[column] for column in PUBLIC_COLUMNS}
    client["last_used_at"] = _iso(now)
    return client


def active_client(db_path: Path, client_id: str | None) -> dict[str, Any] | None:
    """The client row ``client_id`` names, or ``None`` when it is gone, revoked or expired.

    A long-lived MCP session authenticates once, at startup, and the row it authenticated as can be revoked while the
    process is still running: a panel turn's token is revoked when the turn ends or is stopped. A tool that must not
    outlive its token asks this on every call, so a late call is refused instead of acting on a token that is gone.
    """
    key = str(client_id or "").strip()
    if not key:
        return None
    now = _utc_now()
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM mcp_clients WHERE client_id=?", (key,)).fetchone()
    if row is None or row["revoked_at"]:
        return None
    if row["expires_at"]:
        expires = _parse_timestamp(row["expires_at"])
        if expires is None or expires <= now:
            return None
    return {column: row[column] for column in PUBLIC_COLUMNS}


def revoke(db_path: Path, name: str) -> int:
    """Revoke every active row of ``name``; returns how many were revoked (0 when the name is unknown or already
    revoked)."""
    with connect(Path(db_path)) as conn:
        cursor = conn.execute(
            "UPDATE mcp_clients SET revoked_at=? WHERE name=? AND revoked_at IS NULL",
            (_iso(_utc_now()), str(name or "").strip()),
        )
        return int(cursor.rowcount or 0)


def active_client_kinds(db_path: Path, name: str, *, include_revoked: bool = False) -> list[str]:
    """The distinct ``kind`` values of the rows named ``name``, newest first: active rows only, or every row with
    ``include_revoked`` (a client whose token is already revoked can still have an entry in its configuration)."""
    client_name = str(name or "").strip()
    if not client_name:
        return []
    active_only = "" if include_revoked else " AND revoked_at IS NULL"
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            f"SELECT kind FROM mcp_clients WHERE name=?{active_only} ORDER BY created_at DESC",
            (client_name,),
        ).fetchall()
    seen: list[str] = []
    for row in rows:
        kind = str(row["kind"])
        if kind not in seen:
            seen.append(kind)
    return seen


def list_clients(db_path: Path) -> list[dict[str, Any]]:
    """Every registered client, newest first, without hashes or tokens."""
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            f"SELECT {', '.join(PUBLIC_COLUMNS)} FROM mcp_clients ORDER BY created_at DESC, name"
        ).fetchall()
    return [{column: row[column] for column in PUBLIC_COLUMNS} for row in rows]


def active_kinds(db_path: Path) -> frozenset[str]:
    """The kinds that have at least one active registration: not revoked, and not expired.

    ``ask`` needs this for a ``REGISTRATION`` advisor backend (ADR 0013 §3): without an active row of that kind the
    advisor CLI has no AGI Maestro server to call, so the turn is refused instead of run blind.
    """
    now = _utc_now()
    kinds: set[str] = set()
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            "SELECT kind, expires_at FROM mcp_clients WHERE revoked_at IS NULL"
        ).fetchall()
    for row in rows:
        expires = _parse_timestamp(row["expires_at"])
        if row["expires_at"] and (expires is None or expires <= now):
            continue  # an unreadable expiry fails closed, exactly as `authenticate` does
        kinds.add(str(row["kind"]))
    return frozenset(kinds)
