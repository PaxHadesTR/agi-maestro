"""The real MCP server entry point (`python -m agi_maestro mcp-serve`) as a separate process: it starts, lists its tools
(execution tools only when explicitly enabled, and only for a registered client), survives malformed input and answers
in the client's framing."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import mcp_auth, paths  # noqa: E402
from agi_maestro.db import initialize  # noqa: E402
from agi_maestro.mcp_server import EXECUTION_TOOL_NAMES  # noqa: E402


def _start(tmp_path: Path, *, register: bool = True, **env_extra: str) -> subprocess.Popen:
    home = tmp_path / "home"
    db = home / "database" / "auditor.db"
    initialize(db)
    env = paths.child_environment(home=home, db=db)
    env.pop("AGI_MAESTRO_APPLY", None)
    env.pop(mcp_auth.ENV_TOKEN, None)
    if register:  # ADR 0013 §4: only a registered client gets tools
        _, token = mcp_auth.issue_token(db, name="process-test", kind="generic")
        env[mcp_auth.ENV_TOKEN] = token
    env.update(env_extra)
    return subprocess.Popen([sys.executable, "-m", "agi_maestro", "mcp-serve"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)


def _line(proc: subprocess.Popen, payload: bytes) -> dict[str, Any]:
    proc.stdin.write(payload + b"\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def _stop(proc: subprocess.Popen) -> None:
    proc.stdin.close()
    proc.wait(timeout=30)
    proc.stdout.close()
    proc.stderr.close()


def test_server_process_starts_lists_tools_and_survives_bad_input(tmp_path: Path) -> None:
    proc = _start(tmp_path)
    try:
        init = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode())
        assert init["result"]["capabilities"]["tools"] is not None
        tools = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode())
        names = {t["name"] for t in tools["result"]["tools"]}
        assert "agimaestro_get_status" in names
        assert EXECUTION_TOOL_NAMES <= names  # a registered client gets the execution tools (ADR 0013 §4)
        assert "agimaestro_authorize_execution" not in names
        # A batch, null and invalid UTF-8 are answered, not fatal.
        assert _line(proc, b'[{"jsonrpc": "2.0", "id": 3, "method": "ping"}]')["error"]["code"] == -32600
        assert _line(proc, b"null")["error"]["code"] == -32600
        assert _line(proc, b"\xff\xfe{")["error"]["code"] == -32700
        # Still alive and answering in the client's framing (Content-Length here).
        body = json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}).encode()
        proc.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        proc.stdin.flush()
        header = proc.stdout.readline()
        assert header.lower().startswith(b"content-length:")
        proc.stdout.readline()  # blank separator line
        reply = json.loads(proc.stdout.read(int(header.split(b":")[1])))
        assert reply == {"jsonrpc": "2.0", "id": 4, "result": {}}
    finally:
        _stop(proc)
    assert proc.returncode == 0


@pytest.mark.parametrize("value", ["1"])
def test_server_process_offers_execution_tools_when_enabled(tmp_path: Path, value: str) -> None:
    proc = _start(tmp_path, AGI_MAESTRO_APPLY=value)
    try:
        tools = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode())
        names = {t["name"] for t in tools["result"]["tools"]}
        assert EXECUTION_TOOL_NAMES <= names and "agimaestro_authorize_execution" not in names
    finally:
        _stop(proc)


def test_server_process_without_a_token_lists_no_tools_and_names_register(tmp_path: Path) -> None:
    proc = _start(tmp_path, register=False)
    try:
        init = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode())
        assert init["result"]["serverInfo"]["name"] == "agi-maestro"
        assert _line(proc, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode())["result"] == {}
        tools = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode())
        assert tools["result"]["tools"] == []
        called = _line(proc, json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                         "params": {"name": "agimaestro_get_status", "arguments": {}}}).encode())
        assert called["result"]["isError"] is True
        assert "agimaestro mcp register --client" in called["result"]["content"][0]["text"]
    finally:
        _stop(proc)
    assert proc.returncode == 0
