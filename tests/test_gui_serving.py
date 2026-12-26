"""ADR 0018 §1: serving `/ui/`, the GUI's own routes and the session cookie on the API.

Every test starts the real server in a thread on port 0, against a `tmp_path` home with a seeded database and a `ui/`
directory of its own, and calls it with `http.client`. No test starts a real Engine, opens a browser or sleeps.
"""

from __future__ import annotations

import http.client
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import gui_auth, notifications
from agi_maestro.db import connect, initialize
from agi_maestro.engine import api
from gui_setup import password_payload

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
# ADR 0018 §1's set, as every `/ui/` answer must carry it.
UI_SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}
PASSWORD = "mango-tuesday-42"
OTHER = "another-good-one-7"
# The marker a parametrized case's body carries where the one-time setup token goes (ADR 0018 §1).
SETUP_TOKEN_MARKER = "__setup_token__"


class Clock:
    """A clock a test moves by hand: no test ever sleeps."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


def _ui_dir(tmp_path: Path) -> Path:
    """A `ui/` directory of the test's own: the page, its script and style, and a file outside it."""
    root = tmp_path / "ui"
    root.mkdir(exist_ok=True)
    (root / "index.html").write_text(
        '<!DOCTYPE html><html><body><script src="/ui/app.js"></script></body></html>\n', encoding="utf-8"
    )
    (root / "app.js").write_text("console.log('app');\n", encoding="utf-8")
    (root / "app.css").write_text("body { margin: 0; }\n", encoding="utf-8")
    (root / "data.json").write_text("{}\n", encoding="utf-8")
    (root / "logo.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>\n', encoding="utf-8")
    (tmp_path / "secret.txt").write_text("not the GUI's\n", encoding="utf-8")
    return root


def _no_autostart_probe(home: Path) -> dict[str, Any]:
    """The autostart entry without a platform tool: no test starts `powershell.exe`, `systemctl` or `launchctl`."""
    return {"platform": "linux", "supported": True, "installed": False, "enabled": False}


def _start(tmp_path: Path, *, clock: Any = None) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    if not db_path.is_file():
        initialize(db_path)
    api.ensure_token(tmp_path)
    return api.start_server(
        home=tmp_path, db_path=db_path, clock=clock, autostart=_no_autostart_probe, ui_dir=_ui_dir(tmp_path)
    )


def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    token: str | None = None,
    cookie: str | None = None,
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
        if cookie is not None:
            sent["Cookie"] = cookie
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


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _gui_post(
    server: api.EngineApi,
    path: str,
    payload: Any,
    *,
    cookie: str | None = None,
    origin: str | None = None,
    header: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header, unless a test says otherwise."""
    headers = {"Origin": origin if origin is not None else _origin(server)}
    if header:
        headers["X-AGI-Maestro"] = "1"
    return _request(
        server, "POST", path, cookie=cookie, headers=headers, body=json.dumps(payload).encode("utf-8")
    )


def _cookie_header(headers: dict[str, str]) -> str:
    """The `Cookie` header of a `Set-Cookie` answer."""
    return headers["set-cookie"].split(";", 1)[0]


def _cookie_value(cookie: str) -> str:
    return cookie.split("=", 1)[1]


def _sign_in(server: api.EngineApi, password: str = PASSWORD) -> str:
    """Set the password on the first call and return the `Cookie` header of the new session."""
    status, headers, raw = _gui_post(server, "/ui/api/password", password_payload(server.home, password))
    assert status == 200, raw
    return _cookie_header(headers)


def _events(db_path: Path) -> list[str]:
    """Every event the outbox recorded, oldest first."""
    with connect(db_path) as conn:
        rows = conn.execute("SELECT event FROM notification_outbox ORDER BY notification_id")
        return [str(row["event"]) for row in rows]


def _ui_request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    cookie: str | None = None,
    body: bytes | None = None,
    content_type: str | None = "application/json",
    headers: dict[str, str] | None = None,
    host: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One `/ui/` request; `Origin: "same"` is replaced by this listener's own origin."""
    sent = dict(headers or {})
    if sent.get("Origin") == "same":
        sent["Origin"] = _origin(server)
    return _request(
        server, method, path, cookie=cookie, headers=sent, body=body, content_type=content_type, host=host
    )


def _gui_post_kwargs(
    payload: Any, *, headers: dict[str, str] | None = None, setup_token: bool = False, **overrides: Any
) -> dict[str, Any]:
    """The `_ui_request` arguments of a `/ui/api` POST with the same-origin `Origin` and the custom header.

    `setup_token` puts the marker a first visit's body carries where the one-time token goes: a parametrized case is
    built before a server exists, so `_with_setup_token` fills it in from the server's own data directory.
    """
    if setup_token:
        payload = {**payload, "setup_token": SETUP_TOKEN_MARKER}
    sent = {"Origin": "same", "X-AGI-Maestro": "1"}
    sent.update(headers or {})
    kwargs: dict[str, Any] = {"body": json.dumps(payload).encode("utf-8"), "headers": sent}
    kwargs.update(overrides)
    return kwargs


def _with_setup_token(kwargs: dict[str, Any], server: api.EngineApi) -> dict[str, Any]:
    """Fill a parametrized case's setup-token marker with the token the server's home holds."""
    body = kwargs.get("body")
    if not body or SETUP_TOKEN_MARKER.encode("utf-8") not in body:
        return kwargs
    token = gui_auth.ensure_setup_token(server.home) or ""
    return {**kwargs, "body": body.replace(SETUP_TOKEN_MARKER.encode("utf-8"), token.encode("utf-8"))}


def _ui_case_state(server: api.EngineApi, setup: str) -> str | None:
    """The state a header case needs, and the cookie it signs in with."""
    if setup == "none":
        return None
    _gui_post(server, "/ui/api/password", password_payload(server.home, PASSWORD))
    if setup == "locked":
        for _ in range(5):
            _gui_post(server, "/ui/api/session", {"password": "wrong-password-1"})
        return None
    if setup == "session":
        status, headers, _ = _gui_post(server, "/ui/api/session", {"password": PASSWORD})
        assert status == 200
        return _cookie_header(headers)
    return None


# Every `/ui/` route and every status it answers, for the header test: the state the case needs, the request, and the
# status it must get. `Origin: "same"` is the listener's own origin, which only the test knows.
UI_HEADER_CASES = [
    pytest.param("none", "GET", "/ui/", {}, 200, id="page"),
    pytest.param("none", "GET", "/ui/app.js", {}, 200, id="script"),
    pytest.param("none", "GET", "/ui/nowhere.txt", {}, 404, id="static-404"),
    pytest.param("none", "GET", "/ui", {}, 404, id="bare-ui-404"),
    pytest.param("none", "POST", "/ui/app.js", {"body": b"{}"}, 405, id="static-405"),
    pytest.param("none", "GET", "/ui/", {"headers": {"Origin": "http://evil.example"}}, 403, id="static-403"),
    pytest.param("none", "GET", "/ui/", {"host": "evil.example:80"}, 421, id="static-421"),
    pytest.param("none", "PUT", "/ui/", {}, 405, id="static-method-405"),
    pytest.param("none", "GET", "/ui/api/state", {}, 200, id="state-200"),
    pytest.param("none", "GET", "/ui/api/nowhere", {}, 404, id="api-get-404"),
    pytest.param(
        "none", "GET", "/ui/api/state", {"headers": {"Origin": "http://evil.example"}}, 403, id="api-get-403"
    ),
    pytest.param("none", "POST", "/ui/api/password", {"body": b"{}"}, 403, id="api-no-origin-403"),
    pytest.param(
        "none", "POST", "/ui/api/password", {"body": b"{}", "headers": {"Origin": "same"}}, 403,
        id="api-no-header-403",
    ),
    pytest.param(
        "none", "POST", "/ui/api/password", _gui_post_kwargs({}, content_type="text/plain"), 415, id="api-415"
    ),
    pytest.param(
        "none", "POST", "/ui/api/password",
        _gui_post_kwargs({}, body=b"", headers={"Content-Length": "abc"}), 411, id="api-411",
    ),
    pytest.param(
        "none", "POST", "/ui/api/password",
        _gui_post_kwargs({}, body=b"", headers={"Content-Length": str(api.MAX_UI_BODY_BYTES + 1)}),
        413, id="api-413",
    ),
    pytest.param(
        "none", "POST", "/ui/api/password", _gui_post_kwargs({}), 400, id="api-password-required-400"
    ),
    pytest.param(
        "none", "POST", "/ui/api/password",
        _gui_post_kwargs({"password": "12345678"}, setup_token=True), 400,
        id="api-password-rule-400",
    ),
    pytest.param(
        "none", "POST", "/ui/api/password", _gui_post_kwargs({"password": PASSWORD}, setup_token=True), 200,
        id="api-password-200",
    ),
    pytest.param(
        "password", "POST", "/ui/api/password", _gui_post_kwargs({"password": OTHER}, setup_token=True), 409,
        id="api-password-409",
    ),
    pytest.param(
        "none", "POST", "/ui/api/session", _gui_post_kwargs({"password": PASSWORD}), 409,
        id="api-session-not-set-409",
    ),
    pytest.param(
        "password", "POST", "/ui/api/session", _gui_post_kwargs({"password": "wrong-password-1"}), 401,
        id="api-session-401",
    ),
    pytest.param(
        "locked", "POST", "/ui/api/session", _gui_post_kwargs({"password": PASSWORD}), 423,
        id="api-session-423",
    ),
    pytest.param(
        "password", "POST", "/ui/api/session", _gui_post_kwargs({"password": PASSWORD}), 200,
        id="api-session-200",
    ),
    pytest.param("none", "POST", "/ui/api/logout", _gui_post_kwargs({}), 200, id="api-logout-200"),
    pytest.param(
        "none", "POST", "/ui/api/password/change",
        _gui_post_kwargs({"current": PASSWORD, "new": OTHER}), 401, id="api-change-401",
    ),
    pytest.param(
        "session", "POST", "/ui/api/password/change", _gui_post_kwargs({}), 400, id="api-change-400"
    ),
    pytest.param(
        "session", "POST", "/ui/api/password/change",
        _gui_post_kwargs({"current": "not-the-password", "new": OTHER}), 401, id="api-change-wrong-401",
    ),
    pytest.param(
        "session", "POST", "/ui/api/password/change",
        _gui_post_kwargs({"current": PASSWORD, "new": OTHER}), 200, id="api-change-200",
    ),
    pytest.param("none", "POST", "/ui/api/nowhere", _gui_post_kwargs({}), 404, id="api-post-404"),
]


@pytest.fixture()
def env(tmp_path: Path) -> Any:
    """The real server on a throw-away home, with its own `ui/` directory and an injected clock."""
    clock = Clock()
    server = _start(tmp_path, clock=clock)
    try:
        yield {"home": tmp_path, "server": server, "clock": clock, "token": api.read_token(tmp_path)}
    finally:
        server.stop()


# --- the static files -------------------------------------------------------------------------------------------------

def test_the_page_and_its_files_are_served(env: dict[str, Any]) -> None:
    server = env["server"]

    status, headers, body = _request(server, "GET", "/ui/")
    assert status == 200
    assert headers["content-type"] == "text/html; charset=utf-8"
    assert b"/ui/app.js" in body

    for path, content_type in (
        ("/ui/app.js", "text/javascript; charset=utf-8"),
        ("/ui/app.css", "text/css; charset=utf-8"),
        ("/ui/data.json", "application/json; charset=utf-8"),
        ("/ui/logo.svg", "image/svg+xml"),
    ):
        status, headers, _ = _request(server, "GET", path)
        assert status == 200, path
        assert headers["content-type"] == content_type, path


def test_every_ui_answer_carries_the_headers(env: dict[str, Any]) -> None:
    server = env["server"]

    for path in ("/ui/", "/ui/app.js", "/ui/app.css", "/ui/projects/alpha", "/ui/nowhere.txt", "/ui/../secret.txt"):
        status, headers, _ = _request(server, "GET", path)
        assert headers["content-security-policy"] == CSP, path
        assert headers["x-frame-options"] == "DENY", path
        assert headers["x-content-type-options"] == "nosniff", path
        assert headers["referrer-policy"] == "no-referrer", path
        assert headers["cache-control"] == "no-store", path
        assert status in (200, 404), path


@pytest.mark.parametrize(("setup", "method", "path", "kwargs", "expected"), UI_HEADER_CASES)
def test_every_ui_route_and_status_carries_the_security_headers(
    env: dict[str, Any], setup: str, method: str, path: str, kwargs: dict[str, Any], expected: int
) -> None:
    """ADR 0018 §1: the JSON answers of `/ui/api` and their refusals carry the same headers as a file."""
    server = env["server"]
    cookie = _ui_case_state(server, setup)
    kwargs = _with_setup_token(kwargs, server)

    status, headers, _ = _ui_request(server, method, path, cookie=cookie, **kwargs)

    assert status == expected, (method, path)
    for name, value in UI_SECURITY_HEADERS.items():
        assert headers.get(name) == value, (method, path, status, name)


def test_a_client_route_gets_the_page(env: dict[str, Any]) -> None:
    status, headers, body = _request(env["server"], "GET", "/ui/projects/alpha")

    assert status == 200
    assert headers["content-type"] == "text/html; charset=utf-8"
    assert b"/ui/app.js" in body


def test_a_path_outside_the_directory_is_refused(env: dict[str, Any]) -> None:
    for path in (
        "/ui/../secret.txt",
        "/ui/%2e%2e/secret.txt",
        "/ui/..%2fsecret.txt",
        "/ui/%2e%2e%2fsecret.txt",
        "/ui/sub/../../secret.txt",
    ):
        status, _, _ = _request(env["server"], "GET", path)
        assert status == 404, path


def test_a_symlink_is_refused(env: dict[str, Any], tmp_path: Path) -> None:
    link = env["server"].ui_dir / "link.txt"
    try:
        link.symlink_to(tmp_path / "secret.txt")
    except (OSError, NotImplementedError):
        pytest.skip("this platform does not create a symlink without a privilege")

    status, _, _ = _request(env["server"], "GET", "/ui/link.txt")

    assert status == 404


def test_an_unknown_extension_is_404(env: dict[str, Any]) -> None:
    (env["server"].ui_dir / "notes.txt").write_text("x", encoding="utf-8")

    assert _request(env["server"], "GET", "/ui/notes.txt")[0] == 404


def test_the_bare_ui_path_is_not_a_route(env: dict[str, Any]) -> None:
    assert _request(env["server"], "GET", "/ui")[0] == 404


def test_a_post_to_a_static_file_is_405(env: dict[str, Any]) -> None:
    status, headers, _ = _request(env["server"], "POST", "/ui/app.js", body=b"{}")

    assert status == 405
    assert headers["content-security-policy"] == CSP


def test_the_host_check_applies_to_the_ui(env: dict[str, Any]) -> None:
    assert _request(env["server"], "GET", "/ui/", host="evil.example:80")[0] == 421


def test_a_foreign_origin_is_refused_on_the_ui(env: dict[str, Any]) -> None:
    for origin in ("http://evil.example", "null", "http://127.0.0.1:1"):
        status, _, _ = _request(env["server"], "GET", "/ui/", headers={"Origin": origin})
        assert status == 403, origin


# --- the GUI's own routes ---------------------------------------------------------------------------------------------

def test_the_state_route_needs_no_session(env: dict[str, Any]) -> None:
    status, _, body = _request(env["server"], "GET", "/ui/api/state")

    assert status == 200
    assert _json(body) == {
        "password_set": False,
        "password_set_at": None,
        "signed_in": False,
        "locked_until": None,
        # The elevation window of ADR 0019 §2.2: closed until a correct password opens it.
        "elevated_until": None,
        # The first visit needs the one-time token `agimaestro gui` prints; the token itself is never in an answer.
        "setup_token_required": True,
    }


def test_setting_the_password_signs_in(env: dict[str, Any]) -> None:
    server = env["server"]

    status, headers, body = _gui_post(server, "/ui/api/password", password_payload(server.home, PASSWORD))

    assert status == 200
    cookie = headers["set-cookie"]
    assert cookie.startswith("agm_session=")
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie
    assert "Domain" not in cookie
    document = _json(body)
    assert document["password_set"] is True
    assert document["signed_in"] is True
    assert document["password_set_at"]
    # The cookie authenticates a read of the API.
    assert _request(server, "GET", "/api/v1/status", cookie=_cookie_header(headers))[0] == 200


def test_setting_it_twice_is_409(env: dict[str, Any]) -> None:
    _gui_post(env["server"], "/ui/api/password", password_payload(env["server"].home, PASSWORD))

    status, _, body = _gui_post(env["server"], "/ui/api/password", password_payload(env["server"].home, OTHER))

    assert status == 409
    assert _json(body)["status"] == 409


def test_a_lost_first_password_race_is_409_without_a_session_or_a_notification(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exclusive create is what refuses the loser: no session, no second notification, no overwrite."""
    server = env["server"]
    db_path = env["home"] / "database" / "agi-maestro.db"
    _gui_post(server, "/ui/api/password", password_payload(server.home, PASSWORD))
    sessions = server.sessions.count()
    # The window the API's own check leaves open: `is_set` says no while the file is there.
    monkeypatch.setattr(gui_auth, "is_set", lambda home: False)

    status, headers, body = _gui_post(server, "/ui/api/password", password_payload(server.home, OTHER))

    assert status == 409
    assert "set-cookie" not in headers
    assert _json(body)["status"] == 409
    assert server.sessions.count() == sessions
    assert _events(db_path).count(notifications.GUI_PASSWORD_SET) == 1
    assert gui_auth.verify(env["home"], PASSWORD)["ok"] is True


def test_a_rule_failure_is_400_with_the_code(env: dict[str, Any]) -> None:
    status, _, body = _gui_post(env["server"], "/ui/api/password", password_payload(env["server"].home, "12345678"))

    assert status == 400
    document = _json(body)
    assert document["error"] == "password_rule"
    assert document["rule"] == "run"
    assert document["message"]


def test_a_missing_password_field_is_400(env: dict[str, Any]) -> None:
    assert _gui_post(env["server"], "/ui/api/password", {})[0] == 400
    assert _gui_post(env["server"], "/ui/api/session", {})[0] == 400


@pytest.mark.parametrize(
    "path", ["/ui/api/password", "/ui/api/session", "/ui/api/logout", "/ui/api/password/change"]
)
def test_every_ui_api_post_needs_the_origin_and_the_header(env: dict[str, Any], path: str) -> None:
    server = env["server"]
    body = json.dumps({"password": PASSWORD, "current": PASSWORD, "new": OTHER}).encode("utf-8")

    # No Origin at all.
    assert _request(server, "POST", path, body=body)[0] == 403, path
    # A foreign Origin.
    status, _, _ = _request(
        server, "POST", path, body=body, headers={"Origin": "http://evil.example", "X-AGI-Maestro": "1"}
    )
    assert status == 403, path
    # `Origin: null`.
    status, _, _ = _request(
        server, "POST", path, body=body, headers={"Origin": "null", "X-AGI-Maestro": "1"}
    )
    assert status == 403, path
    # The exact same-origin value, without the custom header.
    status, _, _ = _request(server, "POST", path, body=body, headers={"Origin": _origin(server)})
    assert status == 403, path


def test_a_refused_post_is_answered_although_its_body_comes_later(env: dict[str, Any]) -> None:
    """A refusal sent over an unread body ended in a connection reset, and the client never saw the 403."""
    import socket
    import time

    server = env["server"]
    body = b"x" * 20000
    head = (
        f"POST /ui/api/logout HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\nOrigin: http://evil.example\r\n"
        f"X-AGI-Maestro: 1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")
    for _ in range(5):
        with socket.create_connection(("127.0.0.1", server.port), timeout=10) as client:
            client.sendall(head)
            time.sleep(0.1)
            client.sendall(body[:10000])
            time.sleep(0.05)
            client.sendall(body[10000:])
            assert client.recv(4096).startswith(b"HTTP/1.1 403")


def test_a_ui_api_get_with_a_foreign_origin_is_403(env: dict[str, Any]) -> None:
    status, _, _ = _request(env["server"], "GET", "/ui/api/state", headers={"Origin": "http://evil.example"})

    assert status == 403


def test_a_ui_api_post_that_is_not_json_is_415(env: dict[str, Any]) -> None:
    status, _, _ = _request(
        env["server"],
        "POST",
        "/ui/api/session",
        headers={"Origin": _origin(env["server"]), "X-AGI-Maestro": "1"},
        body=b"{}",
        content_type="text/plain",
    )

    assert status == 415


def test_a_ui_api_body_over_16_kb_is_refused(env: dict[str, Any]) -> None:
    status, _, _ = _request(
        env["server"],
        "POST",
        "/ui/api/session",
        headers={
            "Origin": _origin(env["server"]),
            "X-AGI-Maestro": "1",
            "Content-Length": str(api.MAX_UI_BODY_BYTES + 1),
        },
        body=b"",
    )

    assert status == 413


def test_an_unknown_ui_api_path_is_404(env: dict[str, Any]) -> None:
    assert _request(env["server"], "GET", "/ui/api/nowhere")[0] == 404
    assert _gui_post(env["server"], "/ui/api/nowhere", {})[0] == 404


# --- signing in and the lock ------------------------------------------------------------------------------------------

def test_sign_in_counts_wrong_passwords_and_locks(env: dict[str, Any]) -> None:
    server = env["server"]
    _gui_post(server, "/ui/api/password", password_payload(server.home, PASSWORD))

    for left in (4, 3, 2, 1):
        status, _, body = _gui_post(server, "/ui/api/session", {"password": "wrong-password-1"})
        assert status == 401
        assert _json(body)["error"] == "wrong_password"
        assert _json(body)["attempts_left"] == left

    status, _, body = _gui_post(server, "/ui/api/session", {"password": "wrong-password-1"})
    assert status == 423
    assert _json(body)["error"] == "locked"
    assert _json(body)["locked_until"]

    # The right password is refused while the lock is on, and the state says when it ends.
    assert _gui_post(server, "/ui/api/session", {"password": PASSWORD})[0] == 423
    assert _json(_request(server, "GET", "/ui/api/state")[2])["locked_until"]


def test_the_lock_survives_a_new_server(tmp_path: Path) -> None:
    clock = Clock()
    first = _start(tmp_path, clock=clock)
    try:
        _gui_post(first, "/ui/api/password", password_payload(first.home, PASSWORD))
        for _ in range(5):
            _gui_post(first, "/ui/api/session", {"password": "wrong-password-1"})
    finally:
        first.stop()

    second = _start(tmp_path, clock=clock)
    try:
        status, _, body = _gui_post(second, "/ui/api/session", {"password": PASSWORD})
        assert status == 423
        assert _json(body)["error"] == "locked"
    finally:
        second.stop()


def test_a_correct_sign_in_gives_a_cookie(env: dict[str, Any]) -> None:
    server = env["server"]
    _gui_post(server, "/ui/api/password", password_payload(server.home, PASSWORD))

    status, headers, body = _gui_post(server, "/ui/api/session", {"password": PASSWORD})

    assert status == 200
    assert headers["set-cookie"].startswith("agm_session=")
    assert _json(body)["signed_in"] is True


def test_signing_in_without_a_password_is_409(env: dict[str, Any]) -> None:
    status, _, body = _gui_post(env["server"], "/ui/api/session", {"password": PASSWORD})

    assert status == 409
    assert _json(body)["error"] == "password_not_set"


# --- the cookie on the API --------------------------------------------------------------------------------------------

def test_a_session_cookie_authenticates_the_api_reads(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    for path in ("/api/v1/status", "/api/v1/projects", "/api/v1/jobs", "/api/v1/notifications"):
        status, _, _ = _request(server, "GET", path, cookie=cookie)
        assert status == 200, path


def test_a_bearer_token_with_an_origin_is_still_refused(env: dict[str, Any]) -> None:
    server = env["server"]

    status, _, _ = _request(
        server, "GET", "/api/v1/status", token=env["token"], headers={"Origin": _origin(server)}
    )

    assert status == 403


def test_a_cookie_get_may_carry_the_same_origin(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    assert _request(server, "GET", "/api/v1/status", cookie=cookie, headers={"Origin": _origin(server)})[0] == 200
    assert _request(server, "GET", "/api/v1/status", cookie=cookie, headers={"Origin": "http://localhost:1"})[0] == 403
    assert _request(server, "GET", "/api/v1/status", cookie=cookie, headers={"Origin": "null"})[0] == 403


def test_the_bearer_token_never_creates_a_session(env: dict[str, Any]) -> None:
    server = env["server"]

    assert _request(server, "GET", "/api/v1/status", token=env["token"])[0] == 200

    assert _json(_request(server, "GET", "/ui/api/state")[2])["signed_in"] is False
    assert server.sessions.count() == 0


def test_a_cookie_post_to_the_api_is_refused(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    status, _, _ = _request(
        server,
        "POST",
        "/api/v1/jobs",
        cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps({"kind": "audit", "project_key": "alpha"}).encode("utf-8"),
    )

    assert status == 403


def test_logout_ends_the_session(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    status, headers, _ = _gui_post(server, "/ui/api/logout", {}, cookie=cookie)

    assert status == 200
    assert "Max-Age=0" in headers["set-cookie"]
    assert _request(server, "GET", "/api/v1/status", cookie=cookie)[0] == 401


def test_logout_all_ends_every_session(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    gui_auth.bump_epoch(env["home"])

    assert _request(server, "GET", "/api/v1/status", cookie=cookie)[0] == 401


def test_changing_the_password_ends_the_other_sessions(env: dict[str, Any]) -> None:
    server = env["server"]
    first = _sign_in(server)
    status, headers, _ = _gui_post(server, "/ui/api/session", {"password": PASSWORD})
    assert status == 200
    second = _cookie_header(headers)

    status, headers, _ = _gui_post(
        server, "/ui/api/password/change", {"current": PASSWORD, "new": OTHER}, cookie=first
    )

    assert status == 200
    fresh = _cookie_header(headers)
    assert fresh != first
    assert _request(server, "GET", "/api/v1/status", cookie=second)[0] == 401
    assert _request(server, "GET", "/api/v1/status", cookie=first)[0] == 401
    assert _request(server, "GET", "/api/v1/status", cookie=fresh)[0] == 200


def test_changing_the_password_needs_a_session(env: dict[str, Any]) -> None:
    status, _, _ = _gui_post(
        env["server"], "/ui/api/password/change", {"current": PASSWORD, "new": OTHER}
    )

    assert status == 401


def test_changing_the_password_checks_the_current_one(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    status, _, body = _gui_post(
        server, "/ui/api/password/change", {"current": "not-the-password", "new": OTHER}, cookie=cookie
    )

    assert status == 401
    assert _json(body)["error"] == "wrong_password"


def test_the_event_stream_accepts_a_cookie_and_rechecks_it(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        connection.request(
            "GET", "/api/v1/events", headers={"Host": f"127.0.0.1:{server.port}", "Cookie": cookie}
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/event-stream; charset=utf-8"
    finally:
        connection.close()

    # The stream re-checks its session on every poll: ending the session ends the stream.
    value = _cookie_value(cookie)
    assert server.stream_still_valid(None, value) is True
    server.sessions.end(value)
    assert server.stream_still_valid(None, value) is False


def test_an_invalid_bearer_never_ends_a_cookie_stream(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bearer that did not authenticate is not a credential: the stream checks only the session."""
    server = env["server"]
    cookie = _sign_in(server)
    seen: list[tuple[str | None, str | None]] = []

    def record(write: Any, token: str | None = None, session: str | None = None) -> None:
        seen.append((token, session))

    monkeypatch.setattr(server, "stream", record)

    status, _, _ = _request(
        server, "GET", "/api/v1/events", cookie=cookie, headers={"Authorization": "Bearer not-the-token"}
    )

    assert status == 200
    assert seen == [(None, _cookie_value(cookie))]


def test_a_valid_bearer_streams_on_the_token(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: an authenticated bearer is the credential, with or without a cookie beside it."""
    server = env["server"]
    cookie = _sign_in(server)
    seen: list[tuple[str | None, str | None]] = []

    def record(write: Any, token: str | None = None, session: str | None = None) -> None:
        seen.append((token, session))

    monkeypatch.setattr(server, "stream", record)

    assert _request(server, "GET", "/api/v1/events", token=env["token"])[0] == 200
    assert _request(server, "GET", "/api/v1/events", token=env["token"], cookie=cookie)[0] == 200

    assert seen == [(env["token"], None), (env["token"], _cookie_value(cookie))]
