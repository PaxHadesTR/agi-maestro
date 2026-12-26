"""ADR 0015 §5: the Engine's local HTTP API.

Every test here starts the real server in a thread on port 0, against a `tmp_path` home with a seeded database, and
calls it with `http.client`. The projects, runs and findings come from the MCP tests' own fixture
(`test_mcp_and_review._setup_mcp_env`), so the two surfaces are compared on the same database.

No test starts a real Engine, a real agent CLI or a real audit: `ensure_engine` is faked, and the job tests only read
the queue.
"""

from __future__ import annotations

import builtins
import http.client
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, cli_exit, osplatform, paths, redaction  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, jobs, runner, schedules  # noqa: E402
from test_engine_runner import FakeClock, FakeProcess, FakeSpawner  # noqa: E402
from test_mcp_and_review import _setup_mcp_env  # noqa: E402

# The two findings the MCP fixture publishes: the same ones `test_mcp_and_review` uses.
FINDINGS: list[dict[str, Any]] = [
    {
        "finding_id": "F-MCP-1",
        "fingerprint": "fp-mcp-critical-race",
        "title": "Async race condition in balance transfer",
        "check_id": "BUG-CONCURRENCY",
        "subcategory": "V1",
        "severity": "CRITICAL",
        "confidence": "CONFIRMED",
        "file_path": "src/ledger.py",
        "symbol": "transfer_funds",
        "line_start": 42,
        "line_end": 58,
        "evidence": "Unlocked read-modify-write across await boundary",
        "impact": "Double-spend under concurrent requests",
        "recommendation": "Use atomic row-level update with WHERE balance >= amount",
    },
    {
        "finding_id": "F-MCP-2",
        "fingerprint": "fp-mcp-low-speculative",
        "title": "Potential timeout tune",
        "check_id": "BUG-ERRORS",
        "subcategory": "V5",
        "severity": "LOW",
        "confidence": "SPECULATIVE",
        "file_path": "src/client.py",
        "symbol": "fetch",
        "line_start": 10,
        "line_end": 12,
        "evidence": "Timeout is 30s",
        "impact": "Slow fallback",
        "recommendation": "Consider 10s timeout",
    },
]

# Every path ADR 0015 §5 keeps off HTTP, plus the MCP tool names they would be shaped like.
NEVER_EXPOSED: tuple[str, ...] = (
    "/api/v1/decisions",
    "/api/v1/apply",
    "/api/v1/approve",
    "/api/v1/authorize-execution",
    "/api/v1/policy",
    "/api/v1/routing/approve",
    # A project's settings are readable since ADR 0018 §2 (`GET /api/v1/projects/<key>/settings`); changing them is
    # what stays human-only, and a POST to that path is not a route at all.
    "/api/v1/projects/alpha/settings/approval-mode",
    "/api/v1/mcp/register",
    "/api/v1/rubrics/approve",
    "/api/v1/suppressions/approve",
    "/api/v1/tools/pull",
    "/api/v1/engine/install",
    "/api/v1/engine/rotate-token",
    # The webhook's address is readable since ADR 0019 §2.4 (`GET /api/v1/notifications/webhook` answers its origin
    # and its format and nothing else); setting and removing it stay human-only, and a POST to that path is no route.
    "/api/v1/notifications/webhook/secret",
    "/api/v1/secrets",
    "/api/v1/reports/RUN-MCP-1/upload",
    "/api/v1/agimaestro_save_decisions",
    "/api/v1/agimaestro_authorize_execution",
    "/api/v1/agimaestro_start_execution",
    "/api/v1/agimaestro_finalize_execution",
    "/api/v1/agimaestro_register_project",
    "/api/v1/agimaestro_project_settings",
    "/api/v1/agimaestro_schedule_status",
    "/api/v1/agimaestro_audit_now",
    "/api/v1/",
    "/api/v1",
    "/api/v2/status",
    "/",
)


# --- fakes and helpers -----------------------------------------------------------------------------------------------

class EnsureRecorder:
    """A fake `ensure_engine`: it records the call and never starts anything."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, home: Path, **kwargs: Any) -> dict[str, Any]:
        self.calls.append({"home": home, **kwargs})
        return {"pid": os.getpid(), "started": True}


class FakeApi:
    """A fake listener: the port it would have bound, and whether it was stopped."""

    def __init__(self, port: int = 54321) -> None:
        self.port = port
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


def _no_autostart_probe(home: Path) -> dict[str, Any]:
    """The autostart entry without a platform tool: no test starts `powershell.exe`, `systemctl` or `launchctl`.

    The builder's own `entry` is here on purpose: the API leaves it out, and `test_api_reads_gui` pins that.
    """
    return {
        "platform": osplatform.autostart_platform(),
        "supported": True,
        "installed": False,
        "enabled": False,
        "entry": str(home / "agimaestro-engine.service"),
    }


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _publish(dispatcher: Any) -> dict[str, Any]:
    """Publish the fixture's findings through the MCP tool, so the run has a report and findings."""
    return dispatcher.call_tool(
        "agimaestro_publish_report",
        {"project_key": "alpha", "run_id": "RUN-MCP-1", "findings": FINDINGS},
    )


def _start(home: Path, db_path: Path, ensure: Any = None) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    api.ensure_token(home)
    return api.start_server(
        home=home, db_path=db_path, ensure=ensure or EnsureRecorder(), autostart=_no_autostart_probe
    )


def _mcp_dispatcher(home: Path, db_path: Path, ensure: Any) -> Any:
    """The MCP dispatcher on the same database, so a guard's answer can be compared with the API's."""
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=home)
    dispatcher.engine_ensure = ensure
    return dispatcher


def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    token: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    host: str | None = None,
    content_type: str | None = "application/json",
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": host if host is not None else f"127.0.0.1:{server.port}"}
        if token is not None:
            sent["Authorization"] = f"Bearer {token}"
        if body is not None and content_type is not None:
            sent["Content-Type"] = content_type
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, raw
    finally:
        connection.close()


def _json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"))


def _raw(
    server: api.EngineApi, request: bytes, *, timeout: float = 10.0
) -> tuple[int, dict[str, str], bytes]:
    """One request written as bytes, for what `http.client` will not send (a duplicate Host, a bad target)."""
    connection = socket.create_connection(("127.0.0.1", server.port), timeout=timeout)
    try:
        connection.sendall(request)
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = connection.recv(4096)
            if not chunk:
                break
            raw += chunk
        head, _, body = raw.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length") or 0)
        while len(body) < length:
            chunk = connection.recv(4096)
            if not chunk:
                break
            body += chunk
        return status, headers, body
    finally:
        connection.close()


def _get(server: api.EngineApi, path: str, token: str, **kwargs: Any) -> tuple[int, dict[str, str], Any]:
    status, headers, raw = _request(server, "GET", path, token=token, **kwargs)
    return status, headers, _json(raw) if raw else None


def _post(
    server: api.EngineApi, path: str, token: str, payload: Any = None, **kwargs: Any
) -> tuple[int, dict[str, str], Any]:
    body = json.dumps(payload if payload is not None else {}).encode("utf-8")
    status, headers, raw = _request(server, "POST", path, token=token, body=body, **kwargs)
    return status, headers, _json(raw) if raw else None


def _open_stream(server: api.EngineApi, token: str, path: str = "/api/v1/events") -> tuple[Any, Any]:
    """Open one event stream and return its connection and its response, headers already read."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    connection.request(
        "GET",
        path,
        headers={"Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"},
    )
    return connection, connection.getresponse()


def _next_event(response: Any, *, lines: int = 400) -> dict[str, Any] | None:
    """The next event of a stream: `{"event": ..., "data": ...}`, or `{"comment": ...}` for a keep-alive."""
    name: str | None = None
    data: str | None = None
    for _ in range(lines):
        line = response.fp.readline()
        if not line:
            return None
        text = line.decode("utf-8").rstrip("\r\n")
        if text.startswith(":"):
            return {"comment": text[1:].strip()}
        if text.startswith("event:"):
            name = text.split(":", 1)[1].strip()
        elif text.startswith("data:"):
            data = text.split(":", 1)[1].strip()
        elif text == "" and (name is not None or data is not None):
            return {"event": name, "data": json.loads(data) if data else None}
    return None


# --- fixtures --------------------------------------------------------------------------------------------------------

@pytest.fixture()
def env(tmp_path: Path) -> Any:
    """The MCP fixture's project, run and findings, plus the real API server on the same database."""
    db_path, dispatcher, _server = _setup_mcp_env(tmp_path)
    _publish(dispatcher)
    ensure = EnsureRecorder()
    server = _start(tmp_path, db_path, ensure)
    try:
        yield {
            "home": tmp_path,
            "db": db_path,
            "mcp": dispatcher,
            "server": server,
            "ensure": ensure,
            "token": api.read_token(tmp_path),
        }
    finally:
        server.stop()


@pytest.fixture()
def clean_env(tmp_path: Path) -> Any:
    """One project in a real git repository and nothing else: the audit guards start from a clean slate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('alpha', 'Alpha', ?, 'proj-alpha')",
            (str(repo),),
        )
        conn.commit()
    ensure = EnsureRecorder()
    server = _start(tmp_path, db_path, ensure)
    dispatcher = _mcp_dispatcher(tmp_path, db_path, ensure)
    try:
        yield {
            "home": tmp_path,
            "db": db_path,
            "repo": repo,
            "server": server,
            "ensure": ensure,
            "mcp": dispatcher,
            "token": api.read_token(tmp_path),
        }
    finally:
        server.stop()


# --- authentication --------------------------------------------------------------------------------------------------

def test_a_request_without_a_token_is_refused(env: dict[str, Any]) -> None:
    status, headers, body = _get(env["server"], "/api/v1/status", token=None)  # type: ignore[arg-type]

    assert status == 401
    assert headers["www-authenticate"] == "Bearer"
    assert body["status"] == 401
    assert env["token"] not in json.dumps(body)


def test_a_wrong_token_is_refused(env: dict[str, Any]) -> None:
    status, headers, _ = _get(env["server"], "/api/v1/status", token="agm_engine_wrong")

    assert status == 401
    assert headers["www-authenticate"] == "Bearer"


def test_a_token_in_the_query_string_is_refused(env: dict[str, Any]) -> None:
    token = env["token"]
    # Without the header, and with it: the query string is refused either way (ADR 0015 §5).
    status, _, _ = _get(env["server"], f"/api/v1/status?token={token}", token=None)  # type: ignore[arg-type]
    assert status == 401
    status, _, _ = _get(env["server"], f"/api/v1/status?access_token={token}", token=token)
    assert status == 401
    # SSE included: the GUI streams with `fetch`, not `EventSource`.
    status, _, _ = _get(env["server"], f"/api/v1/events?token={token}", token=token)
    assert status == 401


def test_the_right_token_answers(env: dict[str, Any]) -> None:
    status, headers, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    assert headers["content-type"].startswith("application/json")
    assert "projects" in body


def test_a_rotated_token_replaces_the_old_one(env: dict[str, Any]) -> None:
    old = env["token"]
    new = api.rotate_token(env["home"])

    assert new != old
    assert _get(env["server"], "/api/v1/status", token=old)[0] == 401
    assert _get(env["server"], "/api/v1/status", token=new)[0] == 200


# --- hardening -------------------------------------------------------------------------------------------------------

def test_a_wrong_host_is_refused(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"], host="evil.example:80")

    assert status == 421
    assert body["status"] == 421


def test_localhost_is_an_allowed_host(env: dict[str, Any]) -> None:
    status, _, _ = _get(
        env["server"], "/api/v1/status", token=env["token"], host=f"localhost:{env['server'].port}"
    )

    assert status == 200


def test_any_origin_is_refused(env: dict[str, Any]) -> None:
    status, headers, _ = _get(
        env["server"], "/api/v1/status", token=env["token"], headers={"Origin": "http://evil.example"}
    )

    assert status == 403
    assert "access-control-allow-origin" not in headers
    assert "access-control-allow-credentials" not in headers


def test_put_and_delete_are_refused(env: dict[str, Any]) -> None:
    for method in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        status, _, _ = _request(env["server"], method, "/api/v1/status", token=env["token"])
        assert status == 405, method


def test_a_post_that_is_not_json_is_refused(env: dict[str, Any]) -> None:
    status, _, body = _request(
        env["server"],
        "POST",
        "/api/v1/jobs",
        token=env["token"],
        body=b"{}",
        content_type="text/plain",
    )

    assert status == 415
    assert body


def test_a_body_over_64_kb_is_refused(env: dict[str, Any]) -> None:
    # The declared length is what the server checks before reading, so the test declares it and sends nothing: the
    # answer is the same, and the connection closes cleanly.
    status, _, _ = _request(
        env["server"],
        "POST",
        "/api/v1/jobs",
        token=env["token"],
        headers={"Content-Length": str(api.MAX_BODY_BYTES + 1), "Content-Type": "application/json"},
    )

    assert status == 413


def test_a_post_without_a_token_is_refused_before_its_body(env: dict[str, Any]) -> None:
    # The declared length is never sent: a server that read the body before the token would wait for it.
    started = time.monotonic()
    status, _, body = _request(
        env["server"],
        "POST",
        "/api/v1/jobs",
        headers={"Content-Length": "1024", "Content-Type": "application/json"},
    )

    assert status == 401
    assert _json(body)["status"] == 401
    assert time.monotonic() - started < 5


def test_a_stalled_request_is_dropped_at_the_deadline(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "REQUEST_DEADLINE_SECONDS", 0.3)
    connection = socket.create_connection(("127.0.0.1", env["server"].port), timeout=10)
    try:
        # The headers are never finished: the deadline closes the connection instead of holding the thread.
        connection.sendall(
            f"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{env['server'].port}\r\n".encode("ascii")
        )
        started = time.monotonic()
        assert connection.recv(1024) == b""
        assert time.monotonic() - started < 5
    finally:
        connection.close()


def test_the_seventeenth_connection_is_refused(env: dict[str, Any]) -> None:
    idle = []
    try:
        for _ in range(api.MAX_CONNECTIONS):
            idle.append(socket.create_connection(("127.0.0.1", env["server"].port), timeout=10))
        # The server takes a slot per connection; the next one is refused once all sixteen are held. Under a loaded
        # full run the sixteen threads can take a few seconds to start, so wait up to 9 s: still below the server's
        # 10 s request deadline, after which the idle connections would be dropped and their slots freed.
        deadline = time.monotonic() + 9
        while True:
            status, headers, body = _get(env["server"], "/api/v1/status", token=env["token"])
            if status == 503:
                break
            assert time.monotonic() < deadline, "the seventeenth connection was never refused"
            time.sleep(0.05)
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["connection"] == "close"
        assert body["status"] == 503
    finally:
        for connection in idle:
            connection.close()


def test_an_absolute_form_target_is_refused(env: dict[str, Any]) -> None:
    port = env["server"].port
    for target in ("http://evil.example/api/v1/status", "//evil.example/api/v1/status"):
        request = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {env['token']}\r\n\r\n"
        ).encode("ascii")
        status, headers, body = _raw(env["server"], request)
        # The standard library collapses a leading `//` to `/` (CPython 3.12+), so that target arrives as the path
        # `/evil.example/...` and is refused as unknown (404); the absolute form never reaches a route either way.
        # Python versions differ on that collapse, so a `//` target may also be refused as malformed (400).
        expected = {400, 404} if target.startswith("//") else {400}
        assert status in expected, target
        assert headers["cache-control"] == "no-store", target
        assert _json(body)["status"] == status, target


def test_a_duplicate_host_header_is_refused(env: dict[str, Any]) -> None:
    port = env["server"].port
    request = (
        f"GET /api/v1/status HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Authorization: Bearer {env['token']}\r\n\r\n"
    ).encode("ascii")

    status, headers, body = _raw(env["server"], request)

    assert status == 400
    assert headers["cache-control"] == "no-store"
    assert _json(body)["status"] == 400


def test_an_unknown_method_is_refused_with_the_hardening_headers(env: dict[str, Any]) -> None:
    port = env["server"].port
    for method in ("TRACE", "CONNECT", "FROBNICATE"):
        request = (
            f"{method} /api/v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {env['token']}\r\n\r\n"
        ).encode("ascii")
        status, headers, body = _raw(env["server"], request)
        assert status == 405, method
        assert headers["cache-control"] == "no-store", method
        assert headers["x-content-type-options"] == "nosniff", method
        assert headers["connection"] == "close", method
        assert _json(body)["status"] == 405, method


def test_a_malformed_request_line_gets_json_with_the_hardening_headers(env: dict[str, Any]) -> None:
    status, headers, body = _raw(env["server"], b"GARBAGE\r\n\r\n")

    assert status == 400
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["connection"] == "close"
    assert _json(body)["status"] == 400


def test_a_sibling_path_is_not_the_prefix(env: dict[str, Any]) -> None:
    for path in ("/api/v1status", "/api/v1jobs", "/api/v1events", "/api/v1runs"):
        status, _, _ = _get(env["server"], path, token=env["token"])
        assert status == 404, path


def test_every_answer_carries_no_store_and_nosniff(env: dict[str, Any]) -> None:
    token = env["token"]
    answers = [
        _request(env["server"], "GET", "/api/v1/status", token=token),
        _request(env["server"], "GET", "/api/v1/status"),
        _request(env["server"], "GET", "/api/v1/status", token=token, host="evil.example"),
        _request(env["server"], "GET", "/api/v1/status", token=token, headers={"Origin": "http://x"}),
        _request(env["server"], "PUT", "/api/v1/status", token=token),
        _request(env["server"], "POST", "/api/v1/jobs", token=token, body=b"{}", content_type="text/plain"),
        _request(env["server"], "GET", "/api/v1/nowhere", token=token),
        _request(env["server"], "GET", "/api/v1/reports/RUN-MCP-1", token=token),
    ]

    for status, headers, _ in answers:
        assert headers["cache-control"] == "no-store", status
        assert headers["x-content-type-options"] == "nosniff", status


def test_each_request_is_one_log_line(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    lines: list[tuple[str, dict[str, Any]]] = []

    def log(event: str, **fields: Any) -> None:
        lines.append((event, fields))

    api.ensure_token(tmp_path)
    server = api.start_server(home=tmp_path, db_path=db_path, log=log)
    try:
        token = api.read_token(tmp_path)
        _get(server, "/api/v1/status?project=alpha", token=token)
        _get(server, "/api/v1/status", token="agm_engine_wrong")
    finally:
        server.stop()

    requests = [fields for event, fields in lines if event == "API_REQUEST"]
    assert len(requests) == 2
    assert requests[0]["method"] == "GET"
    assert requests[0]["path"] == "/api/v1/status"  # the query is never logged
    assert requests[0]["status"] == 200
    assert isinstance(requests[0]["duration_ms"], float)
    assert requests[1]["status"] == 401
    assert token not in json.dumps(lines)


# --- the read endpoints, against the MCP tools ---------------------------------------------------------------

def test_status_agrees_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])
    mcp = env["mcp"].call_tool("agimaestro_get_status", {})

    assert status == 200
    assert body["projects"] == mcp["projects"]
    assert body["recent_events"] == mcp["recent_events"]
    assert body["verification_queue"] == mcp["verification_queue"]
    assert body["quality_metrics"] == mcp["quality_metrics"]
    # The Engine's own status is what the API adds (ADR 0015 §5).
    assert body["engine"]["version"]
    assert body["engine"]["counts"]["QUEUED"] == 0
    assert body["engine"]["running_jobs"] == []


def test_status_reports_the_engines_own_state(env: dict[str, Any]) -> None:
    started = datetime.now(timezone.utc) - timedelta(seconds=90)
    paths.engine_state_path(env["home"]).write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "version": "9.9.9",
                "started_at": started.isoformat(timespec="seconds"),
                "api_port": env["server"].port,
            }
        ),
        encoding="utf-8",
    )

    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    assert body["engine"]["running"] is True
    assert body["engine"]["version"] == "9.9.9"
    assert body["engine"]["api_port"] == env["server"].port
    assert body["engine"]["uptime_seconds"] >= 89


def test_projects_agree_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/projects", token=env["token"])
    mcp = env["mcp"].call_tool("agimaestro_get_status", {})

    assert status == 200
    assert body["count"] == 1
    assert body["projects"] == mcp["projects"]


def test_runs_and_one_run(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/runs?project=alpha&limit=5", token=env["token"])

    assert status == 200
    assert body["count"] == 1
    assert body["runs"][0]["run_id"] == "RUN-MCP-1"

    status, _, one = _get(env["server"], "/api/v1/runs/RUN-MCP-1", token=env["token"])
    assert status == 200
    # The one run also says whether its report was published (ADR 0020 §6), which approval may start an execution
    # (metadata only, never the token) and how many findings carry an active APPLY decision, for the run page's
    # Authorize button (ADR 0018 §3); the list does not.
    assert one.pop("report_publication") is None
    assert one.pop("execution_approval") is None
    assert one.pop("active_apply_count") == 0
    assert one == body["runs"][0]

    assert _get(env["server"], "/api/v1/runs/RUN-UNKNOWN", token=env["token"])[0] == 404


def test_findings_agree_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/findings?run_id=RUN-MCP-1&limit=50&offset=0", token=env["token"])
    mcp = env["mcp"].call_tool(
        "agimaestro_list_findings",
        {"project_key": "alpha", "run_id": "RUN-MCP-1", "limit": 50, "offset": 0},
    )

    assert status == 200
    assert body == mcp
    assert body["count"] == 2
    assert body["next_offset"] is None

    # Paged like the MCP tool: one finding per page, and the second page is the last one.
    _, _, first = _get(env["server"], "/api/v1/findings?run_id=RUN-MCP-1&limit=1&offset=0", token=env["token"])
    assert first["count"] == 1 and first["next_offset"] == 1
    _, _, second = _get(env["server"], "/api/v1/findings?run_id=RUN-MCP-1&limit=1&offset=1", token=env["token"])
    assert second["count"] == 1 and second["next_offset"] is None
    assert first["findings"][0]["finding_id"] != second["findings"][0]["finding_id"]

    assert _get(env["server"], "/api/v1/findings", token=env["token"])[0] == 400
    # The MCP tool's page cap is the API's: a bigger page is a bad request, not a 500.
    assert _get(env["server"], "/api/v1/findings?run_id=RUN-MCP-1&limit=200", token=env["token"])[0] == 400


def test_the_report_is_markdown(env: dict[str, Any]) -> None:
    status, headers, raw = _request(env["server"], "GET", "/api/v1/reports/RUN-MCP-1", token=env["token"])

    assert status == 200
    assert headers["content-type"] == "text/markdown; charset=utf-8"
    text = raw.decode("utf-8")
    assert "Severity vs. Confidence Matrix" in text
    assert "No Checkbox Authorization" in text

    assert _request(env["server"], "GET", "/api/v1/reports/RUN-UNKNOWN", token=env["token"])[0] == 404


def test_a_report_outside_the_reports_directory_is_not_read(env: dict[str, Any]) -> None:
    outside = env["home"] / "outside.md"
    outside.write_text("not a report\n", encoding="utf-8")
    with connect(env["db"]) as conn:
        conn.execute("UPDATE audit_runs SET report_path=? WHERE run_id='RUN-MCP-1'", (str(outside),))
        conn.commit()

    status, _, _ = _request(env["server"], "GET", "/api/v1/reports/RUN-MCP-1", token=env["token"])

    assert status == 404
    # The same file reached through `..` is refused too: the check is on the resolved path.
    with connect(env["db"]) as conn:
        conn.execute(
            "UPDATE audit_runs SET report_path=? WHERE run_id='RUN-MCP-1'",
            (str(env["home"] / "reports" / ".." / "outside.md"),),
        )
        conn.commit()
    assert _request(env["server"], "GET", "/api/v1/reports/RUN-MCP-1", token=env["token"])[0] == 404


def _insert_canonical_findings(env: dict[str, Any]) -> None:
    """The fixture's two findings as canonical rows, so the run has a report to export (ADR 0016 §1)."""
    with connect(env["db"]) as conn:
        for finding in FINDINGS:
            conn.execute(
                """INSERT INTO findings(
                       finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                       severity, confidence, file_path, symbol, line_start, line_end, evidence, impact,
                       recommendation, lifecycle, verification_status)
                   VALUES(?, 'alpha', 'RUN-MCP-1', ?, ?, 'bugs', ?, 'E2', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN',
                          'VERIFIED')""",
                (
                    finding["finding_id"], finding["fingerprint"], finding["title"], finding["check_id"],
                    finding["severity"], finding["confidence"], finding["file_path"], finding["symbol"],
                    finding["line_start"], finding["line_end"], finding["evidence"], finding["impact"],
                    finding["recommendation"],
                ),
            )
        conn.commit()


def test_the_sarif_report_agrees_with_the_mcp_tool(env: dict[str, Any]) -> None:
    _insert_canonical_findings(env)

    status, headers, body = _get(env["server"], "/api/v1/reports/RUN-MCP-1/sarif", token=env["token"])
    mcp = env["mcp"].call_tool("agimaestro_export_report", {"run_id": "RUN-MCP-1"})

    assert status == 200
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert body == mcp
    assert body["version"] == "2.1.0"
    assert [result["properties"]["finding_id"] for result in body["runs"][0]["results"]] == [
        "F-MCP-1", "F-MCP-2",
    ]

    # The advisories are opt-in, exactly as on the MCP tool.
    _, _, with_advisories = _get(
        env["server"], "/api/v1/reports/RUN-MCP-1/sarif?include_advisories=1", token=env["token"]
    )
    assert with_advisories == env["mcp"].call_tool(
        "agimaestro_export_report", {"run_id": "RUN-MCP-1", "include_advisories": True}
    )

    assert _get(env["server"], "/api/v1/reports/RUN-UNKNOWN/sarif", token=env["token"])[0] == 404
    # The upload is human-only: there is no route for it at all.
    assert _get(env["server"], "/api/v1/reports/RUN-MCP-1/upload", token=env["token"])[0] == 404


def test_jobs_agree_with_the_queue(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})

    status, _, body = _get(env["server"], "/api/v1/jobs?limit=10", token=env["token"])
    assert status == 200
    assert body["jobs"] == [jobs.job_summary(row) for row in jobs.list_jobs(env["db"], limit=10)]

    status, _, one = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])
    assert status == 200
    assert one == jobs.job_document(jobs.get_job(env["db"], job["job_id"]))

    assert _get(env["server"], "/api/v1/jobs/JOB-UNKNOWN", token=env["token"])[0] == 404
    assert _get(env["server"], "/api/v1/jobs?state=NOPE", token=env["token"])[0] == 400


def test_schedules_agree_with_the_schedule_store(env: dict[str, Any]) -> None:
    schedules.sync_schedules(env["db"])

    status, _, body = _get(env["server"], "/api/v1/schedules", token=env["token"])

    assert status == 200
    assert body["schedules"] == schedules.list_documents(env["db"])
    assert body["count"] == len(body["schedules"])
    assert body["count"] >= 1


def test_notifications_agree_with_the_notices(env: dict[str, Any]) -> None:
    from agi_maestro import notifications
    from agi_maestro.model_notices import add_notice

    add_notice(env["db"], "NEW_MODELS", {"models": ["a-model"]})

    status, _, body = _get(env["server"], "/api/v1/notifications", token=env["token"])

    assert status == 200
    # ADR 0015 §6: the endpoint shows the extended outbox rows, with their channel states.
    assert body["notifications"] == notifications.recent_rows(env["db"])
    assert body["count"] == 1
    assert body["notifications"][0]["event"] == "NEW_MODELS"
    assert body["notifications"][0]["severity"] == "info"
    assert body["notifications"][0]["channels"]["desktop"]["state"] == "pending"
    # A read endpoint never marks a notice delivered.
    assert body["notifications"][0]["new"] is True


def test_status_reads_the_notices_without_marking_them_delivered(env: dict[str, Any]) -> None:
    from agi_maestro.model_notices import add_notice, recent_notices

    add_notice(env["db"], "NEW_MODELS", {"models": ["a-model"]})

    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    # The status shows the notice as new ...
    assert body["models"]["notices"][0]["new"] is True
    # ... and leaves it pending: the chat and /notifications still see it as new.
    assert recent_notices(env["db"], mark_delivered=False)[0]["new"] is True
    assert _get(env["server"], "/api/v1/notifications", token=env["token"])[2]["notifications"][0]["new"] is True


def test_agents_agree_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/agents", token=env["token"])

    assert status == 200
    assert body == env["mcp"].call_tool("agimaestro_agents_overview", {})


def test_models_agree_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/models", token=env["token"])

    assert status == 200
    assert body == env["mcp"].call_tool("agimaestro_models_overview", {})


# --- POST /jobs ------------------------------------------------------------------------------------------------------

def test_post_jobs_enqueues_an_audit(clean_env: dict[str, Any]) -> None:
    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )

    assert status == 200
    assert body["status"] == "STARTED"
    assert body["job_id"]
    assert len(clean_env["ensure"].calls) == 1  # ensure_engine was called once, and faked
    with connect(clean_env["db"]) as conn:
        job = conn.execute("SELECT * FROM engine_jobs").fetchone()
        assert job["job_id"] == body["job_id"]
        assert job["kind"] == "audit" and job["state"] == "QUEUED"
        assert job["dedupe_key"] == "audit:alpha"
        assert json.loads(job["payload_json"])["trigger"] == "api"
        # The API counts toward the same daily limit as a chat audit (ADR 0015 §5).
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_NOW_LAUNCHED_FROM_CHAT'"
        ).fetchone()[0] == 1


def test_post_jobs_answers_the_daily_limit_as_mcp_does(clean_env: dict[str, Any]) -> None:
    with connect(clean_env["db"]) as conn:
        for _ in range(3):
            conn.execute(
                "INSERT INTO audit_events(project_key, event_type, details) "
                "VALUES('alpha', 'AUDIT_NOW_LAUNCHED_FROM_CHAT', '{}')"
            )
        conn.commit()

    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )
    mcp = clean_env["mcp"].call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert status == 200
    assert body["status"] == "DAILY_LIMIT_REACHED"
    assert body["limit"] == 3
    assert mcp["status"] == body["status"]
    assert clean_env["ensure"].calls == []


def test_post_jobs_answers_a_pending_report_as_mcp_does(clean_env: dict[str, Any]) -> None:
    with connect(clean_env["db"]) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('R1', 'alpha', 'READY_FOR_REVIEW')"
        )
        conn.commit()

    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )
    mcp = clean_env["mcp"].call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert status == 200
    assert body["status"] == "REPORT_WAITING_FOR_REVIEW"
    assert body["run_id"] == "R1"
    assert mcp["status"] == body["status"]
    assert clean_env["ensure"].calls == []


def test_post_jobs_answers_no_changes_as_mcp_does(clean_env: dict[str, Any]) -> None:
    from agi_maestro.verification import compute_clean_working_tree_hash

    head = _git(clean_env["repo"], "rev-parse", "HEAD")
    with connect(clean_env["db"]) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('R1', 'alpha', 'COMPLETED', ?, ?)",
            (head, compute_clean_working_tree_hash(clean_env["repo"])),
        )
        conn.commit()

    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )
    mcp = clean_env["mcp"].call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert status == 200
    assert body["status"] == "NO_CHANGES"
    assert mcp["status"] == body["status"]
    assert clean_env["ensure"].calls == []


def test_post_jobs_answers_a_fix_in_progress_as_mcp_does(clean_env: dict[str, Any]) -> None:
    with connect(clean_env["db"]) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('R1', 'alpha', 'READY_FOR_REVIEW')")
        conn.execute(
            """INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token,
                   approved_finding_ids, base_commit, working_tree_hash, expires_at)
               VALUES('A1', 'alpha', 'R1', 'tok-1', '[]', 'abc', 'def', '2999-01-01T00:00:00+00:00')"""
        )
        conn.execute(
            """INSERT INTO execution_runs(exec_id, project_key, run_id, approval_id, status, base_commit,
                   working_tree_hash) VALUES('E1', 'alpha', 'R1', 'A1', 'RUNNING', 'abc', 'def')"""
        )
        conn.commit()

    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )
    mcp = clean_env["mcp"].call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert status == 200
    assert body["status"] == "FIX_IN_PROGRESS"
    assert mcp["status"] == body["status"]
    assert clean_env["ensure"].calls == []


def test_post_jobs_answers_a_parked_verification_as_mcp_does(clean_env: dict[str, Any]) -> None:
    later = "2999-01-01T00:00:00+00:00"
    with connect(clean_env["db"]) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('R1', 'alpha', 'VERIFICATION_PENDING')"
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id,
                   base_commit_sha, status, idempotency_key)
               VALUES('V1', 'R1', 'alpha', 'S1', 'abc', 'PENDING', 'iv1')"""
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(job_id, audit_run_id, verification_run_id, project_key,
                   snapshot_id, idempotency_key, status, attempt_count, max_attempts, next_attempt_at)
               VALUES('J1', 'R1', 'V1', 'alpha', 'S1', 'k1', 'QUEUED', 0, 3, ?)""",
            (later,),
        )
        conn.commit()

    status, _, body = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "alpha"}
    )
    mcp = clean_env["mcp"].call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert status == 200
    assert body["status"] == "VERIFICATION_PARKED"
    assert body["run_id"] == "R1"
    assert mcp["status"] == body["status"]
    assert clean_env["ensure"].calls == []


def test_post_jobs_refuses_another_kind(clean_env: dict[str, Any]) -> None:
    for kind in ("model_measure", "delivery", "verification", "", "AUDIT"):
        status, _, body = _post(
            clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": kind, "project_key": "alpha"}
        )
        assert status == 400, kind
        assert body["status"] == 400
    assert clean_env["ensure"].calls == []


def test_post_jobs_refuses_an_unknown_project(clean_env: dict[str, Any]) -> None:
    status, _, _ = _post(
        clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": "nope"}
    )

    assert status == 400


def test_post_jobs_refuses_a_project_key_that_is_not_a_key(clean_env: dict[str, Any]) -> None:
    for key in ("../escape", "a/b", "..", "alpha/../x", "Alpha", "a b", "a" * 49):
        status, _, body = _post(
            clean_env["server"], "/api/v1/jobs", clean_env["token"], {"kind": "audit", "project_key": key}
        )
        assert status == 400, key
        assert body["status"] == 400, key
    # Nothing touched the file system: no launch mutex, no directory named after the key.
    assert not (clean_env["home"] / "locks").exists()
    assert clean_env["ensure"].calls == []


def test_cancel_a_job(clean_env: dict[str, Any]) -> None:
    job = jobs.enqueue(clean_env["db"], "selftest")

    status, _, body = _post(
        clean_env["server"], f"/api/v1/jobs/{job['job_id']}/cancel", clean_env["token"], {}
    )

    assert status == 200
    assert body["state"] == jobs.CANCELLED
    assert jobs.get_job(clean_env["db"], job["job_id"])["state"] == jobs.CANCELLED

    status, _, _ = _post(clean_env["server"], "/api/v1/jobs/JOB-UNKNOWN/cancel", clean_env["token"], {})
    assert status == 404


# --- /events ---------------------------------------------------------------------------------------------------------

def test_a_job_state_change_arrives_as_an_event(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "POLL_SECONDS", 0.05)
    connection, response = _open_stream(env["server"], env["token"])
    try:
        assert response.status == 200
        assert response.getheader("Content-Type").startswith("text/event-stream")
        time.sleep(0.2)  # the stream has taken its snapshot of the queue
        job = jobs.enqueue(env["db"], "selftest")

        event = _next_event(response)
        assert event is not None and event.get("event") == "job"
        assert event["data"]["job_id"] == job["job_id"]
        assert event["data"]["state"] == jobs.QUEUED
    finally:
        connection.close()


def test_the_stream_sends_a_keep_alive(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(api, "KEEPALIVE_SECONDS", 0.05)
    connection, response = _open_stream(env["server"], env["token"])
    try:
        assert response.status == 200
        event = _next_event(response)
        assert event is not None and event.get("comment") == "keep-alive"
    finally:
        connection.close()


def test_the_ninth_stream_is_refused(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "POLL_SECONDS", 0.2)
    streams = []
    try:
        for _ in range(api.MAX_STREAMS):
            connection, response = _open_stream(env["server"], env["token"])
            assert response.status == 200
            streams.append(connection)
        status, _, body = _get(env["server"], "/api/v1/events", token=env["token"])
        assert status == 503
        assert body["status"] == 503
    finally:
        for connection in streams:
            connection.close()


def test_a_rotated_token_ends_an_active_stream(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "POLL_SECONDS", 0.02)
    connection, response = _open_stream(env["server"], env["token"])
    try:
        assert response.status == 200
        api.rotate_token(env["home"])
        # The stream re-reads the token on every poll: the one it presented is gone, so it ends.
        assert _next_event(response) is None
    finally:
        connection.close()


def test_a_deleted_token_ends_an_active_stream(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "POLL_SECONDS", 0.02)
    connection, response = _open_stream(env["server"], env["token"])
    try:
        assert response.status == 200
        paths.engine_token_path(env["home"]).unlink()
        assert _next_event(response) is None
    finally:
        connection.close()


# --- never exposed ---------------------------------------------------------------------------------------------------

def test_every_never_exposed_path_is_404(env: dict[str, Any]) -> None:
    for path in NEVER_EXPOSED:
        status, _, _ = _get(env["server"], path, token=env["token"])
        assert status == 404, path
    # The same paths as a POST are 404 too, not 405: they are not routes at all.
    for path in ("/api/v1/decisions", "/api/v1/approve", "/api/v1/agimaestro_save_decisions"):
        status, _, _ = _post(env["server"], path, token=env["token"], payload={"project_key": "alpha"})
        assert status == 404, path


def test_setting_the_webhook_over_http_is_not_a_route(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`GET /api/v1/notifications/webhook` is the read; a POST to it is no route at all, so nothing is written.

    Setting and removing the webhook stay the GUI families `notify.webhook_set` and `notify.webhook_remove` and the
    terminal's own commands (ADR 0019 §2.4): the read answers the origin and the format, and the write is `404`. The
    secrets file is this test's own, so the developer's machine never decides the answer.
    """
    monkeypatch.setattr(paths, "secrets_path", lambda *args, **kwargs: tmp_path / "config" / "secrets.toml")

    status, _, body = _get(env["server"], "/api/v1/notifications/webhook", token=env["token"])
    assert status == 200
    assert body == {"webhook": False, "origin": None, "format": None}

    for payload in (
        {"url": "https://hooks.example.com/services/T000/B000/abcdefghijklmnopqrstuvwxyz"},
        {"url": "https://hooks.example.com/x", "format": "ntfy"},
        {},
    ):
        status, _, answer = _post(env["server"], "/api/v1/notifications/webhook", token=env["token"], payload=payload)
        assert status == 404, payload
        assert answer["error"] == "Unknown path."

    # Nothing was written: the read still answers that no webhook is set.
    status, _, body = _get(env["server"], "/api/v1/notifications/webhook", token=env["token"])
    assert status == 200
    assert body == {"webhook": False, "origin": None, "format": None}
    assert not (tmp_path / "config" / "secrets.toml").exists()


# --- the token file --------------------------------------------------------------------------------------------------

def test_the_token_file_is_created_and_restricted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Path] = []
    real = osplatform.restrict_to_user

    def recording(path: Path | str) -> bool:
        calls.append(Path(path))
        return real(path)

    monkeypatch.setattr(osplatform, "restrict_to_user", recording)

    token = api.ensure_token(tmp_path)

    target = paths.engine_token_path(tmp_path)
    assert target.is_file()
    assert token.startswith(api.TOKEN_PREFIX)
    assert len(token) > len(api.TOKEN_PREFIX) + 20
    assert api.read_token(tmp_path) == token
    assert calls, "the token file must be restricted to the user"
    assert calls[-1].name.startswith("engine-token")
    if not osplatform.IS_WINDOWS:
        assert target.stat().st_mode & 0o777 == 0o600
    # A second call keeps the token: it is created only when it is missing.
    assert api.ensure_token(tmp_path) == token


def test_the_token_file_is_restricted_before_the_token_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sizes: list[int] = []

    def recording(path: Path | str) -> bool:
        sizes.append(Path(path).stat().st_size)
        return True

    monkeypatch.setattr(osplatform, "restrict_to_user", recording)

    token = api.write_token(tmp_path)

    assert sizes == [0], "the restriction must happen on the empty file, before the token is written"
    assert api.read_token(tmp_path) == token


def test_a_failed_restriction_is_an_error_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "restrict_to_user", lambda path: False)
    monkeypatch.setattr(osplatform, "IS_WINDOWS", False)

    with pytest.raises(OSError):
        api.write_token(tmp_path, "agm_engine_secret")

    assert api.read_token(tmp_path) is None
    assert not list(paths.engine_token_path(tmp_path).parent.glob("engine-token*"))


def test_a_failed_restriction_is_logged_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "restrict_to_user", lambda path: False)
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)

    token = api.write_token(tmp_path, "agm_engine_secret")

    assert api.read_token(tmp_path) == token


def test_redaction_scrubs_the_engine_token(tmp_path: Path) -> None:
    token = api.ensure_token(tmp_path)

    assert token not in redaction.redact_text(f"Authorization: Bearer {token}")
    assert token not in redaction.redact_text(f"token={token}")
    assert token not in redaction.redact_report_text(f"the token is {token}")
    assert redaction.REDACTED in redaction.redact_text(token)


# --- the Engine publishes the port -----------------------------------------------------------------------------------

def _run_engine(tmp_path: Path, *, config: dict[str, Any], start_api: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    jobs.enqueue(db, "selftest")
    seen: dict[str, Any] = {}

    def on_spawn(job_id: str) -> None:
        seen["state"] = runner.read_engine_state(home)

    clock = FakeClock()
    result = runner.run_engine(
        db_path=db,
        home=home,
        stop_after=1,
        spawn_child=FakeSpawner(exits_immediately=True, on_spawn=on_spawn),
        spawn_engine=lambda *args, **kwargs: FakeProcess(pid=1),
        clock=clock,
        sleep=clock.sleep,
        kill_tree=lambda proc: proc.kill(),
        kill_tree_pid=lambda pid: None,
        config=config,
        start_api=start_api,
    )
    return result, seen


def test_the_engine_publishes_the_api_port(tmp_path: Path) -> None:
    fake = FakeApi(port=54321)

    _result, seen = _run_engine(tmp_path, config={}, start_api=lambda **kwargs: fake)

    assert seen["state"]["api_port"] == 54321
    assert fake.stopped is True
    assert not paths.engine_state_path(tmp_path / "home").exists()


def test_the_api_switch_turns_the_listener_off(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []

    def record(**kwargs: Any) -> Any:
        calls.append(kwargs)
        return FakeApi()

    _result, seen = _run_engine(tmp_path, config={"engine": {"api": False}}, start_api=record)

    assert calls == []  # the listener never started
    assert seen["state"]["api_port"] is None
    # The token is still created at the Engine's start: `engine rotate-token` and a client need it.
    assert api.read_token(tmp_path / "home")


def test_the_listener_is_stopped_when_the_state_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeApi(port=54321)

    def broken(home: Path, info: Any) -> Path:
        raise OSError("the state cannot be written")

    monkeypatch.setattr(runner, "_write_engine_state", broken)

    with pytest.raises(OSError):
        _run_engine(tmp_path, config={}, start_api=lambda **kwargs: fake)

    assert fake.stopped is True


def test_the_api_port_is_not_written_to_the_engine_log(tmp_path: Path) -> None:
    fake = FakeApi(port=54321)

    result, _seen = _run_engine(tmp_path, config={}, start_api=lambda **kwargs: fake)

    log = Path(result["log_path"]).read_text(encoding="utf-8")
    assert "ENGINE_API_STARTED" in log
    assert "54321" not in log


# --- the CLI ---------------------------------------------------------------------------------------------------------

def _cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
    *,
    tty: bool = True,
    typed: str = "rotate token",
) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": typed)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def test_rotate_token_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "rotate-token"], tty=False)
    api.write_token(tmp_path, "agm_engine_unchanged")

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "interactive terminal" in capsys.readouterr().err
    assert api.read_token(tmp_path) == "agm_engine_unchanged"


def test_rotate_token_refuses_under_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "rotate-token"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    api.write_token(tmp_path, "agm_engine_unchanged")

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "human-only" in capsys.readouterr().err
    assert api.read_token(tmp_path) == "agm_engine_unchanged"


def test_rotate_token_writes_a_new_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "rotate-token", "--json"])
    api.write_token(tmp_path, "agm_engine_old")

    cli.run()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "ROTATED"
    assert document["token"].startswith(api.TOKEN_PREFIX)
    assert document["token"] != "agm_engine_old"
    assert api.read_token(tmp_path) == document["token"]
    assert document["token_path"] == str(paths.engine_token_path(tmp_path))


def test_rotate_token_refuses_a_wrong_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "rotate-token"], typed="rotate")
    api.write_token(tmp_path, "agm_engine_unchanged")

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "did not match" in capsys.readouterr().err
    assert api.read_token(tmp_path) == "agm_engine_unchanged"


# --- the upkeep document (ADR 0025 §6) --------------------------------------------------------------------------------

def test_the_upkeep_route_needs_the_token_and_answers_the_document(tmp_path: Path) -> None:
    """``GET /api/v1/upkeep`` is the document the Upkeep screen and `agimaestro upkeep --json` answer."""
    home = tmp_path / "home"
    home.mkdir()
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    from agi_maestro.upkeep import journal

    journal.record(
        db_path, kind=journal.REPAIR, code="disk_low", subject="data_disk",
        reason="the retention pass ran, with the owner's limits.",
    )
    server = _start(home, db_path)
    token = api.read_token(home)

    status, _, refused = _get(server, "/api/v1/upkeep", "")
    assert status == 401
    assert "error" in refused

    status, _, document = _get(server, "/api/v1/upkeep", token)
    assert status == 200
    assert set(document) == {"enabled", "last_check", "actions", "counts", "learned", "review", "update"}
    assert [one["code"] for one in document["actions"]] == ["disk_low"]
    assert document["update"]["mode"] in {"notify", "auto", "off"}
    assert document["update"]["command"] == "agimaestro update"


def test_the_upkeep_route_bounds_the_limit_it_is_asked_for(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    from agi_maestro.upkeep import journal

    for index in range(3):
        journal.record(db_path, kind=journal.REPAIR, code="disk_low", subject=f"disk-{index}", reason="ran.")
    server = _start(home, db_path)
    token = api.read_token(home)

    status, _, document = _get(server, "/api/v1/upkeep?limit=2", token)

    assert status == 200
    assert len(document["actions"]) == 2


def test_the_gui_upkeep_route_needs_a_session(tmp_path: Path) -> None:
    """The screen's own route is a `/ui/api` read: a bearer token never reaches it (ADR 0018 §1)."""
    home = tmp_path / "home"
    home.mkdir()
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    server = _start(home, db_path)
    token = api.read_token(home)

    status, _, raw = _request(server, "GET", "/ui/api/upkeep", token=token)

    assert status == 401
    assert json.loads(raw.decode("utf-8"))["error"]


# --- the autostart entry a failed probe answers (engine-a-4) ----------------------------------------------------------

def test_a_probe_that_could_not_answer_says_so_without_its_reason() -> None:
    """engine-a-4: a failed probe used to read as "not installed" and "disabled" on the Engine screen.

    The builder's own ``reason`` is what says the platform could not answer; the API turns it into ``probe_failed``
    and still leaves the reason, the entry and the task's path out of the answer.
    """
    failed = {
        "platform": "linux",
        "supported": False,
        "installed": False,
        "enabled": False,
        "entry": "/home/me/.config/systemd/user/agi-maestro-engine.service",
        "unit": "agi-maestro-engine.service",
        "linger": "loginctl enable-linger me",
        "reason": "FileNotFoundError: systemctl is not on PATH",
    }

    document = api.autostart_entry_document(failed)

    assert document["probe_failed"] is True
    assert document["installed"] is False and document["enabled"] is False
    for field in ("reason", "entry", "unit", "linger"):
        assert field not in document, field
    assert not any("systemctl" in value for value in document.values() if isinstance(value, str))


def test_a_probe_that_answered_carries_no_probe_failed() -> None:
    """A probe that answered says nothing about a failure, so the screen keeps reading its facts."""
    document = api.autostart_entry_document(
        {"platform": "windows", "supported": True, "installed": True, "enabled": True, "last_result": 0}
    )

    assert "probe_failed" not in document
