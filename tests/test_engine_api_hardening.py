"""The security review's hardening of the local HTTP API and the GUI's first visit.

Five findings, one test group each:

- F1: a client that trickles bytes cannot hold a request thread past ``REQUEST_DEADLINE_SECONDS``.
- F2: the first visit needs the one-time setup token only the owner's own OS user can read.
- F3: parallel wrong passwords all count toward the lock.
- F5: a non-ASCII bearer token is a 401, not a 500.
- F6: a second ``agm_session`` cookie from another loopback service does not sign the owner out.

Every test starts the real server in a thread on port 0 against a ``tmp_path`` home, or drives the CLI's own
functions; nothing starts a real Engine, opens a browser or reaches the network.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, gui_auth, osplatform, paths
from agi_maestro.db import initialize
from agi_maestro.engine import api

PASSWORD = "mango-tuesday-42"
OTHER = "another-good-one-7"
UI_ROOT = Path(__file__).resolve().parent.parent / "src" / "agi_maestro" / "ui"


# --- the server -------------------------------------------------------------------------------------------------------

def _no_autostart_probe(home: Path) -> dict[str, Any]:
    """The autostart entry without a platform tool: no test starts `powershell.exe`, `systemctl` or `launchctl`."""
    return {"platform": "linux", "supported": True, "installed": False, "enabled": False}


def _ui_dir(tmp_path: Path) -> Path:
    """A `ui/` directory of the test's own: the page the trickle tests ask for."""
    root = tmp_path / "ui"
    root.mkdir(exist_ok=True)
    (root / "index.html").write_text(
        '<!DOCTYPE html><html><body><script src="/ui/app.js"></script></body></html>\n', encoding="utf-8"
    )
    (root / "app.js").write_text("console.log('app');\n", encoding="utf-8")
    return root


def _start(tmp_path: Path) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    if not db_path.is_file():
        initialize(db_path)
    api.ensure_token(tmp_path)
    return api.start_server(
        home=tmp_path, db_path=db_path, autostart=_no_autostart_probe, ui_dir=_ui_dir(tmp_path)
    )


@pytest.fixture()
def env(tmp_path: Path) -> Any:
    """The real server on a throw-away home, with its own `ui/` directory."""
    server = _start(tmp_path)
    try:
        yield {"home": tmp_path, "server": server, "token": api.read_token(tmp_path)}
    finally:
        server.stop()


def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    token: str | None = None,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    content_type: str | None = "application/json",
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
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


def _gui_post(
    server: api.EngineApi, path: str, payload: Any, *, cookie: str | None = None
) -> tuple[int, dict[str, str], bytes]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    headers = {"Origin": f"http://127.0.0.1:{server.port}", "X-AGI-Maestro": "1"}
    return _request(
        server, "POST", path, cookie=cookie, headers=headers, body=json.dumps(payload).encode("utf-8")
    )


def _set_password(server: api.EngineApi, password: str = PASSWORD) -> str:
    """Set the password with the token `agimaestro gui` would have printed, and answer the `Cookie` header."""
    token = gui_auth.ensure_setup_token(server.home)
    status, headers, raw = _gui_post(server, "/ui/api/password", {"password": password, "setup_token": token})
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


# --- F1: the deadline bounds every read -------------------------------------------------------------------------------

def _trickle_until_closed(connection: socket.socket, *, seconds: float = 3.0) -> float:
    """Send one byte every 0.2 s until the server closes the connection; answer how long that took.

    A close is an empty read on POSIX and a reset (`ConnectionAbortedError`, an `OSError`) on Windows: both mean the
    server stopped serving this request, which is what the deadline is for.
    """
    started = time.monotonic()
    connection.settimeout(0.2)
    while time.monotonic() - started < seconds:
        try:
            connection.sendall(b"x")
        except OSError:
            return time.monotonic() - started
        try:
            if connection.recv(4096) == b"":
                return time.monotonic() - started
        except socket.timeout:
            pass
        except OSError:
            return time.monotonic() - started
        time.sleep(0.2)
    raise AssertionError("the server never closed the trickling connection")


def test_a_trickling_request_line_is_cut_at_the_deadline(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: one byte every 0.2 s and never a newline is still one request, and the deadline ends it."""
    monkeypatch.setattr(api, "REQUEST_DEADLINE_SECONDS", 1.0)
    connection = socket.create_connection(("127.0.0.1", env["server"].port), timeout=10)
    try:
        connection.sendall(b"GET /ui/ HTTP/1.1\r\nHo")
        elapsed = _trickle_until_closed(connection)
    finally:
        connection.close()

    assert elapsed < 3.0


def test_a_trickling_body_is_cut_at_the_deadline(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """F1: a body slower than the deadline is dropped instead of holding the thread for its length."""
    monkeypatch.setattr(api, "REQUEST_DEADLINE_SECONDS", 1.0)
    port = env["server"].port
    connection = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        connection.sendall(
            (
                "POST /ui/api/password HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\n"
                "X-AGI-Maestro: 1\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 1000\r\n\r\n"
            ).encode("ascii")
        )
        elapsed = _trickle_until_closed(connection)
    finally:
        connection.close()

    assert elapsed < 3.0


def test_a_normal_request_still_works(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """F1: the deadline never cuts a request that arrives in one piece."""
    monkeypatch.setattr(api, "REQUEST_DEADLINE_SECONDS", 1.0)

    status, headers, body = _request(env["server"], "GET", "/ui/")

    assert status == 200
    assert headers["content-type"] == "text/html; charset=utf-8"
    assert b"/ui/app.js" in body


# --- F2: the one-time setup token -------------------------------------------------------------------------------------

def test_the_first_visit_without_the_token_is_403_and_sets_nothing(env: dict[str, Any]) -> None:
    """F2: whoever reaches the listener first cannot set the password any more."""
    status, _, body = _gui_post(env["server"], "/ui/api/password", {"password": PASSWORD})

    assert status == 403
    document = _json(body)
    assert document["error"] == "setup_token_required"
    assert document["status"] == 403
    assert document["message"]
    assert paths.gui_password_path(env["home"]).exists() is False
    assert gui_auth.is_set(env["home"]) is False


def test_a_wrong_setup_token_is_403(env: dict[str, Any]) -> None:
    """F2: a token that is not the file's is refused exactly as a missing one."""
    gui_auth.ensure_setup_token(env["home"])

    status, _, body = _gui_post(
        env["server"], "/ui/api/password", {"password": PASSWORD, "setup_token": "not-the-token"}
    )

    assert status == 403
    assert _json(body)["error"] == "setup_token_required"
    assert paths.gui_password_path(env["home"]).exists() is False


def test_the_right_token_sets_the_password_once(env: dict[str, Any]) -> None:
    """F2: the token sets the password, its file is gone, and a second set is the 409 it always was."""
    token = gui_auth.ensure_setup_token(env["home"])
    assert token
    assert paths.gui_setup_token_path(env["home"]).is_file()

    status, headers, body = _gui_post(
        env["server"], "/ui/api/password", {"password": PASSWORD, "setup_token": token}
    )

    assert status == 200
    assert headers["set-cookie"].startswith("agm_session=")
    assert _json(body)["password_set"] is True
    assert paths.gui_setup_token_path(env["home"]).exists() is False
    assert gui_auth.is_set(env["home"]) is True

    status, _, body = _gui_post(
        env["server"], "/ui/api/password", {"password": OTHER, "setup_token": token}
    )

    assert status == 409
    assert _json(body)["status"] == 409


def test_the_state_says_a_token_is_required_and_never_returns_it(env: dict[str, Any]) -> None:
    """F2: the first visit learns that it needs a token, and nothing more."""
    token = gui_auth.ensure_setup_token(env["home"])

    status, _, body = _request(env["server"], "GET", "/ui/api/state")

    assert status == 200
    document = _json(body)
    assert document["setup_token_required"] is True
    assert token not in body.decode("utf-8")
    assert "setup_token" not in document

    _set_password(env["server"])

    assert _json(_request(env["server"], "GET", "/ui/api/state")[2])["setup_token_required"] is False


@pytest.mark.skipif(osplatform.IS_WINDOWS, reason="Windows decides access with ACLs, not a file mode")
def test_the_token_file_is_readable_by_the_user_only(tmp_path: Path) -> None:
    """F2: the token is the owner's own OS user's, so the file is 0o600 like `engine-token`."""
    gui_auth.ensure_setup_token(tmp_path)

    assert paths.gui_setup_token_path(tmp_path).stat().st_mode & 0o777 == 0o600


def test_the_token_is_not_created_when_a_password_is_set(tmp_path: Path) -> None:
    """F2: a set password means no token, so `gui` never prints one again."""
    gui_auth.set_password(tmp_path, PASSWORD)

    assert gui_auth.ensure_setup_token(tmp_path) is None
    assert paths.gui_setup_token_path(tmp_path).exists() is False


def test_setting_the_password_deletes_the_token(tmp_path: Path) -> None:
    """F2: the token that set the password can never set another."""
    token = gui_auth.ensure_setup_token(tmp_path)

    gui_auth.set_password(tmp_path, PASSWORD)

    assert token
    assert paths.gui_setup_token_path(tmp_path).exists() is False
    assert gui_auth.check_setup_token(tmp_path, token) is False


def test_check_setup_token_is_false_without_a_file_or_a_value(tmp_path: Path) -> None:
    """F2: a missing file, a missing value and an empty one are all a refusal."""
    assert gui_auth.check_setup_token(tmp_path, "anything") is False

    token = gui_auth.ensure_setup_token(tmp_path)

    assert gui_auth.check_setup_token(tmp_path, token) is True
    assert gui_auth.check_setup_token(tmp_path, None) is False
    assert gui_auth.check_setup_token(tmp_path, "") is False
    assert gui_auth.check_setup_token(tmp_path, "  ") is False


# --- F2: the CLI's `gui` command --------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    # cli.main() pins the routing store for the process; keep this test's database out of that global.
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _engine_state(tmp_path: Path, port: int = 43210) -> None:
    """The `engine.json` a running Engine writes, so `gui` has a port to open."""
    paths.engine_state_path(tmp_path).write_text(
        json.dumps({"pid": os.getpid(), "api_port": port}), encoding="utf-8"
    )


def test_gui_opens_the_first_visit_with_the_token_in_the_fragment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F2: the owner's own terminal is what hands out the token, and the fragment keeps it out of every log."""
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser", "--json"])
    _engine_state(tmp_path)
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["url"].startswith("http://127.0.0.1:43210/ui/#setup=")
    token = document["url"].split("#setup=", 1)[1]
    assert token == gui_auth.ensure_setup_token(tmp_path)
    assert paths.gui_setup_token_path(tmp_path).is_file()
    assert opened == []


def test_gui_never_hands_the_token_to_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F2: the advisor must not be able to set the owner's password, so it gets no fragment and no token file."""
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser", "--json"])
    _engine_state(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["url"] == "http://127.0.0.1:43210/ui/"
    assert "#setup=" not in document["url"]
    assert paths.gui_setup_token_path(tmp_path).exists() is False


def test_a_reset_issues_a_new_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F2: `gui --reset-password` deletes the old token, and the next `gui` issues a different one."""
    _cli(tmp_path, monkeypatch, ["gui", "--reset-password", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda: "gui reset-password")
    first = gui_auth.ensure_setup_token(tmp_path)
    gui_auth.set_password(tmp_path, PASSWORD)

    cli.main()

    assert gui_auth.is_set(tmp_path) is False
    assert paths.gui_setup_token_path(tmp_path).exists() is False
    second = gui_auth.ensure_setup_token(tmp_path)
    assert second and second != first


# --- F2: the front end ------------------------------------------------------------------------------------------------

def test_the_first_run_screen_handles_the_setup_token() -> None:
    """F2: without a token the screen says how to get one instead of showing a form that cannot work."""
    source = (UI_ROOT / "screens" / "first-run.js").read_text(encoding="utf-8")

    assert "setup_token_required" in source
    assert "firstRun.setupTokenRequired" in source
    assert "getSetupToken" in source
    assert "clearSetupToken" in source
    # The message replaces the form, and a 403 shows the same one.
    assert "showSetupTokenNotice" in source
    assert "form.classList.add(\"agm-hidden\")" in source


def test_the_api_sends_the_setup_token() -> None:
    """F2: the first visit's body carries the token, kept in sessionStorage under the documented key."""
    source = (UI_ROOT / "api.js").read_text(encoding="utf-8")

    assert 'SETUP_TOKEN_STORAGE_KEY = "agm-setup-token"' in source
    assert "setup_token: getSetupToken()" in source
    assert "window.sessionStorage.setItem(SETUP_TOKEN_STORAGE_KEY, token)" in source
    assert "window.sessionStorage.removeItem(SETUP_TOKEN_STORAGE_KEY)" in source


def test_the_app_strips_the_setup_fragment_before_the_router() -> None:
    """F2: the token leaves the address bar before the router reads the hash, and any other hash content stays."""
    app_source = (UI_ROOT / "app.js").read_text(encoding="utf-8")
    api_source = (UI_ROOT / "api.js").read_text(encoding="utf-8")

    assert "captureSetupToken()" in app_source
    assert app_source.index("captureSetupToken()") < app_source.index("startRouter()")
    assert "history.replaceState" in api_source
    assert "window.location.pathname" in api_source
    assert "kept.join" in api_source


def test_the_setup_token_message_is_in_both_catalogs() -> None:
    """F2: the same key in both catalogs, with the Turkish sentence the review asked for."""
    tr = json.loads((UI_ROOT / "i18n" / "tr.json").read_text(encoding="utf-8"))
    en = json.loads((UI_ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))

    assert tr["firstRun.setupTokenRequired"] == (
        "Parolayı belirlemek için GUI'yi terminalde agimaestro gui komutuyla ya da kurulumun oluşturduğu "
        "kısayolla açın."
    )
    assert en["firstRun.setupTokenRequired"].strip()
    assert "agimaestro gui" in en["firstRun.setupTokenRequired"]


# --- F3: parallel wrong passwords all count ---------------------------------------------------------------------------

def test_parallel_wrong_passwords_all_count(tmp_path: Path) -> None:
    """F3: ten guesses at once are ten guesses, so the fifth locks the GUI."""
    gui_auth.set_password(tmp_path, PASSWORD)
    results: list[dict[str, Any]] = []
    barrier = threading.Barrier(10)

    def guess() -> None:
        barrier.wait()
        results.append(gui_auth.verify(tmp_path, "wrong-password-1"))

    threads = [threading.Thread(target=guess) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)

    lock = json.loads(paths.gui_lock_path(tmp_path).read_text(encoding="utf-8"))
    assert len(results) == 10
    assert sum(1 for result in results if result["error"] == "wrong_password") == gui_auth.MAX_ATTEMPTS - 1
    assert lock["attempts"] == gui_auth.MAX_ATTEMPTS
    assert lock["locked_until"]
    assert gui_auth.locked_until(tmp_path) is not None
    assert gui_auth.verify(tmp_path, PASSWORD)["error"] == "locked"


# --- F5: a non-ASCII bearer token is a 401 ----------------------------------------------------------------------------

def test_a_non_ascii_bearer_token_is_401(env: dict[str, Any]) -> None:
    """F5: the comparison is on bytes, so a header with a non-ASCII character is refused, not a 500."""
    status, headers, body = _request(
        env["server"], "GET", "/api/v1/status", headers={"Authorization": "Bearer café"}
    )

    assert status == 401
    assert headers["www-authenticate"] == "Bearer"
    assert _json(body)["status"] == 401


# --- F6: a second session cookie from another loopback service --------------------------------------------------------

def test_a_second_session_cookie_from_another_service_still_signs_in(env: dict[str, Any]) -> None:
    """F6: cookies ignore ports, so the session is the value the store knows, not the first one in the header."""
    cookie = _set_password(env["server"])

    status, _, body = _request(env["server"], "GET", "/ui/api/state", cookie=f"agm_session=junk; {cookie}")

    assert status == 200
    assert _json(body)["signed_in"] is True
    # The API's own reads accept the same header.
    assert _request(env["server"], "GET", "/api/v1/status", cookie=f"agm_session=junk; {cookie}")[0] == 200


def test_a_header_with_only_an_unknown_cookie_is_not_signed_in(env: dict[str, Any]) -> None:
    """F6: the fix never accepts a value the store does not know."""
    _set_password(env["server"])

    status, _, body = _request(env["server"], "GET", "/ui/api/state", cookie="agm_session=junk")

    assert status == 200
    assert _json(body)["signed_in"] is False
