"""ADR 0013 §4: MCP client registration and token authentication.

Only the token's hash is stored, a token is valid only while its row is neither revoked nor expired, and a session
without a valid token gets no tools. Nothing here starts a real client CLI or a real MCP server process.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import mcp_auth, mcp_server, paths
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.mcp_server import (
    CLIENT_NOT_REGISTERED_ERROR,
    AuditorMCPDispatcher,
    MCPStdioServer,
)


def _db(tmp_path: Path) -> Path:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    return db_path


def _row(db_path: Path, client_id: str) -> dict[str, Any]:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM mcp_clients WHERE client_id=?", (client_id,)).fetchone()
    assert row is not None
    return dict(row)


# --- tokens --------------------------------------------------------------------------------------------------------


def test_issue_token_stores_only_the_hash(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    client_id, token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")

    assert token.startswith("agm_")
    assert len(token) > 40
    assert client_id.startswith("MCPC-")
    suffix = client_id.rsplit("-", 1)[1]
    assert len(suffix) == 8 and all(character in "0123456789abcdef" for character in suffix)

    stored = _row(db_path, client_id)
    assert stored["token_hash"] == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert stored["name"] == "laptop" and stored["kind"] == "generic"
    assert stored["revoked_at"] is None and stored["expires_at"] is None
    assert stored["created_at"]
    assert token not in json.dumps(stored)  # the token itself is nowhere in the row


def test_authenticate_returns_the_client_and_updates_last_used(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    client_id, token = mcp_auth.issue_token(db_path, name="laptop", kind="codex")

    client = mcp_auth.authenticate(db_path, token)

    assert client is not None
    assert client["client_id"] == client_id
    assert client["name"] == "laptop" and client["kind"] == "codex"
    assert client["last_used_at"]
    assert "token_hash" not in client
    assert _row(db_path, client_id)["last_used_at"] == client["last_used_at"]


@pytest.mark.parametrize("token", [None, "", "agm_wrong", "not-a-token"])
def test_authenticate_rejects_a_missing_or_unknown_token(tmp_path: Path, token: str | None) -> None:
    db_path = _db(tmp_path)
    mcp_auth.issue_token(db_path, name="laptop", kind="generic")

    assert mcp_auth.authenticate(db_path, token) is None


def test_revoke_stops_the_token_and_counts_the_rows(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")

    assert mcp_auth.revoke(db_path, "laptop") == 1
    assert mcp_auth.authenticate(db_path, token) is None
    assert mcp_auth.revoke(db_path, "laptop") == 0  # already revoked
    assert mcp_auth.revoke(db_path, "nobody") == 0


def test_an_expired_token_is_refused_and_a_future_one_is_accepted(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    now = datetime.now(timezone.utc)
    _, expired = mcp_auth.issue_token(db_path, name="old", kind="generic", expires_at=now - timedelta(minutes=1))
    _, valid = mcp_auth.issue_token(db_path, name="new", kind="generic", expires_at=now + timedelta(hours=1))

    assert mcp_auth.authenticate(db_path, expired) is None
    assert mcp_auth.authenticate(db_path, valid) is not None


def test_registering_an_active_name_rotates_it(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    first_id, first_token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")
    second_id, second_token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")

    assert first_id != second_id and first_token != second_token
    assert mcp_auth.authenticate(db_path, first_token) is None  # the old token stops working immediately
    assert mcp_auth.authenticate(db_path, second_token) is not None
    rows = mcp_auth.list_clients(db_path)
    assert {row["client_id"] for row in rows} == {first_id, second_id}
    assert [row["client_id"] for row in rows if row["revoked_at"] is None] == [second_id]


def test_list_clients_never_shows_a_hash_or_a_token(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="antigravity")

    rows = mcp_auth.list_clients(db_path)

    assert rows and set(rows[0]) == set(mcp_auth.PUBLIC_COLUMNS)
    dumped = json.dumps(rows)
    assert token not in dumped
    assert mcp_auth.hash_token(token) not in dumped
    assert "token_hash" not in dumped


def test_authenticate_compares_the_hash_in_constant_time(tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")
    seen: list[tuple[str, str]] = []
    real_compare = mcp_auth.hmac.compare_digest

    def spy(left: str, right: str) -> bool:
        seen.append((left, right))
        return real_compare(left, right)

    monkeypatch.setattr(mcp_auth.hmac, "compare_digest", spy)

    assert mcp_auth.authenticate(db_path, token) is not None
    digest = mcp_auth.hash_token(token)
    assert seen == [(digest, digest)]


def test_issue_token_rejects_an_unknown_kind_and_an_empty_name(tmp_path: Path) -> None:
    db_path = _db(tmp_path)

    with pytest.raises(ValueError, match="Unknown MCP client kind"):
        mcp_auth.issue_token(db_path, name="laptop", kind="not-a-client")
    with pytest.raises(ValueError, match="needs a name"):
        mcp_auth.issue_token(db_path, name="  ", kind="generic")


# --- storage -------------------------------------------------------------------------------------------------------


def test_migration_creates_the_mcp_clients_table(tmp_path: Path) -> None:
    db_path = _db(tmp_path)

    assert schema_version(db_path) == SCHEMA_VERSION
    with connect(db_path) as conn:
        columns = {row["name"]: row for row in conn.execute("PRAGMA table_info(mcp_clients)")}
        assert set(columns) == {"client_id", "name", "kind", "token_hash", "created_at", "last_used_at",
                                "expires_at", "revoked_at"}
        assert columns["client_id"]["pk"] == 1
        assert columns["token_hash"]["notnull"] == 1
        indexes = {row["name"]: row for row in conn.execute("PRAGMA index_list(mcp_clients)")}
        assert indexes["ux_mcp_clients_active_name"]["unique"] == 1
        assert indexes["ux_mcp_clients_active_name"]["partial"] == 1


def test_the_table_refuses_an_unknown_kind_and_a_second_active_name(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    with connect(db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO mcp_clients(client_id, name, kind, token_hash) VALUES('X','x','nope','h')")
    with connect(db_path) as conn:
        conn.execute("INSERT INTO mcp_clients(client_id, name, kind, token_hash) VALUES('A','dup','generic','h1')")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO mcp_clients(client_id, name, kind, token_hash) VALUES('B','dup','generic','h2')")
        # A revoked row does not block the name: rotation inserts the new row after revoking the old one.
        conn.execute("UPDATE mcp_clients SET revoked_at='2026-11-29T00:00:00+00:00' WHERE client_id='A'")
        conn.execute("INSERT INTO mcp_clients(client_id, name, kind, token_hash) VALUES('C','dup','generic','h3')")


# --- the server ----------------------------------------------------------------------------------------------------


def _dispatcher(tmp_path: Path, *, authenticated: bool = True,
                client: dict[str, Any] | None = None) -> AuditorMCPDispatcher:
    return AuditorMCPDispatcher(db_path=_db(tmp_path), app_home=tmp_path, client=client,
                                authenticated=authenticated)


def test_unauthenticated_session_answers_initialize_and_ping_but_gets_no_tools(tmp_path: Path) -> None:
    server = MCPStdioServer(_dispatcher(tmp_path, authenticated=False))

    assert server.authenticated is False
    init = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None and init["result"]["serverInfo"]["name"] == "agi-maestro"
    assert server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}

    listed = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed["result"]["tools"] == []

    called = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                            "params": {"name": "agimaestro_get_status", "arguments": {}}})
    assert called["result"]["isError"] is True
    assert called["result"]["structuredContent"]["error"] == CLIENT_NOT_REGISTERED_ERROR
    text = called["result"]["content"][0]["text"]
    assert "not registered" in text
    assert "agimaestro mcp register --client" in text


def test_the_dispatcher_refuses_every_tool_without_authentication(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path, authenticated=False)

    assert dispatcher.list_tools() == []
    with pytest.raises(PermissionError, match="not registered"):
        dispatcher.call_tool("agimaestro_get_status", {})


def test_an_authenticated_session_lists_the_same_tools_as_today(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="claude-code")
    client = mcp_auth.authenticate(db_path, token)
    assert client is not None

    authenticated = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path, client=client, authenticated=True)
    library = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    expected = [tool["name"] for tool in library.list_tools()]

    assert [tool["name"] for tool in authenticated.list_tools()] == expected
    assert "agimaestro_authorize_execution" not in expected  # human-only stays human-only
    listed = MCPStdioServer(authenticated).handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert [tool["name"] for tool in listed["result"]["tools"]] == expected


def test_main_authenticates_the_environment_token_once(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="codex")
    captured: dict[str, Any] = {}

    class _FakeDispatcher:
        def __init__(self, **kwargs: Any) -> None:
            captured["dispatcher_kwargs"] = kwargs

    class _FakeServer:
        def __init__(self, dispatcher: Any, **kwargs: Any) -> None:
            captured["server_kwargs"] = kwargs

        def serve_forever(self) -> None:
            captured["served"] = True

    monkeypatch.setattr(mcp_server.paths, "app_home", lambda: tmp_path)
    monkeypatch.setattr(mcp_server.paths, "database_path", lambda home=None: db_path)
    monkeypatch.setattr(mcp_server, "AuditorMCPDispatcher", _FakeDispatcher)
    monkeypatch.setattr(mcp_server, "MCPStdioServer", _FakeServer)
    monkeypatch.setattr(mcp_server, "apply_enabled", lambda: False)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda path: None)
    monkeypatch.setenv(mcp_auth.ENV_TOKEN, token)

    mcp_server.main()

    assert captured["served"] is True
    assert captured["dispatcher_kwargs"]["authenticated"] is True
    assert captured["dispatcher_kwargs"]["client"]["name"] == "laptop"
    assert captured["dispatcher_kwargs"]["allow_execution_tools"] is False
    assert captured["server_kwargs"]["authenticated"] is True


def test_main_leaves_a_session_without_a_token_unauthenticated(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    captured: dict[str, Any] = {}

    class _FakeDispatcher:
        def __init__(self, **kwargs: Any) -> None:
            captured["dispatcher_kwargs"] = kwargs

    class _FakeServer:
        def __init__(self, dispatcher: Any, **kwargs: Any) -> None:
            captured["server_kwargs"] = kwargs

        def serve_forever(self) -> None:
            captured["served"] = True

    monkeypatch.setattr(mcp_server.paths, "app_home", lambda: tmp_path)
    monkeypatch.setattr(mcp_server.paths, "database_path", lambda home=None: db_path)
    monkeypatch.setattr(mcp_server, "AuditorMCPDispatcher", _FakeDispatcher)
    monkeypatch.setattr(mcp_server, "MCPStdioServer", _FakeServer)
    monkeypatch.setattr(mcp_server, "apply_enabled", lambda: False)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda path: None)
    monkeypatch.delenv(mcp_auth.ENV_TOKEN, raising=False)

    mcp_server.main()

    assert captured["dispatcher_kwargs"]["authenticated"] is False
    assert captured["dispatcher_kwargs"]["client"] is None
    assert captured["server_kwargs"]["authenticated"] is False


def test_a_revoked_token_leaves_the_session_unauthenticated(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    _, token = mcp_auth.issue_token(db_path, name="laptop", kind="generic")
    mcp_auth.revoke(db_path, "laptop")

    client = mcp_auth.authenticate(db_path, token)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path, client=client,
                                      authenticated=client is not None)

    assert dispatcher.authenticated is False
    assert dispatcher.list_tools() == []


def test_an_unreadable_expiry_is_rejected_on_write_and_fails_closed_on_read(tmp_path: Path) -> None:
    db = tmp_path / "agi-maestro.db"
    initialize(db)
    with pytest.raises(ValueError, match="not a timestamp"):
        mcp_auth.issue_token(db, name="bad-expiry", kind="generic", expires_at="next tuesday")
    _client_id, token = mcp_auth.issue_token(db, name="tampered", kind="generic")
    with connect(db) as conn:
        conn.execute("UPDATE mcp_clients SET expires_at='not a date' WHERE name='tampered'")
        conn.commit()
    assert mcp_auth.authenticate(db, token) is None


def test_the_server_environment_carries_the_configuration_file_when_one_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "custom" / "config.toml"
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    env = mcp_auth.server_environment(tmp_path, "tok")

    assert env["AGI_MAESTRO_CONFIG"] == str(config.resolve())
    assert env[mcp_auth.ENV_TOKEN] == "tok"


def test_the_server_environment_names_the_default_configuration_file_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What an entry leaves out is inherited from whatever starts it, another installation included (ADR 0026 §1)."""
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)

    env = mcp_auth.server_environment(tmp_path)

    assert env["AGI_MAESTRO_CONFIG"] == str(paths.config_path())
