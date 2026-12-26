"""The operating system's own folder window, and the GUI's fallback when there is none.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a ``tmp_path`` home and
call it with ``http.client``; the picker is driven with a fake child process — a real interpreter that prints one JSON
line and exits, or one that sleeps past the timeout — so no window ever opens on the machine that runs the suite.
``tests/conftest.py`` fails a test that reaches the real ``folder_picker.start_child``, and the module's own child
refuses to open anything while ``AGI_MAESTRO_NO_FOLDER_WINDOW`` is set.

What is pinned:

- ``POST /ui/api/folders/pick`` answers ``PICKED`` with the path (letters outside ASCII intact), ``CANCELLED``, or
  ``UNAVAILABLE`` with one of the four reasons; a second request while the window is open is ``409 busy``; a window
  that outlives the limit is closed and answers ``TIMEOUT``;
- the request waits in its own thread: the rest of the API answers while the window is open, and ``engine stop`` kills
  the child instead of waiting for a person;
- ``GET /ui/api/folders`` lists only folders, sorted ignoring case, hidden ones left out, at most 500, each with its
  ``repo`` flag, plus the drives, the user's home and the parent;
- ``GET /ui/api/folders/describe`` says what the program sees at a path — a repository, its branch, the key `register`
  would give it, made unique — and never raises for a path that does not exist;
- all three need a GUI session: the ``/api/v1`` bearer token never reaches them.
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import cli, folder_picker, osplatform, paths  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api  # noqa: E402

PASSWORD = "mango-tuesday-42"


# --- helpers ---------------------------------------------------------------------------------------------------------

def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    cookie: str | None = None,
    token: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if cookie is not None:
            sent["Cookie"] = cookie
        if token is not None:
            sent["Authorization"] = f"Bearer {token}"
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def _json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8")) if raw else None


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _cookie(server: api.EngineApi, password: str = PASSWORD) -> str:
    """Set the GUI password on the first call, and answer the `Cookie` header of the new session."""
    status, headers, raw = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, password)).encode("utf-8"),
    )
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


def _gui_post(server: api.EngineApi, path: str, payload: Any, *, cookie: str | None = None) -> tuple[int, Any]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    status, _, raw = _request(
        server,
        "POST",
        path,
        cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(payload).encode("utf-8"),
    )
    return status, _json(raw)


def _get(server: api.EngineApi, path: str, *, cookie: str | None = None,
         token: str | None = None) -> tuple[int, Any]:
    status, _, raw = _request(server, "GET", path, cookie=cookie, token=token)
    return status, _json(raw)


def _script(answer: dict[str, Any] | None, *, delay: float = 0.0) -> str:
    """A child that sleeps, then prints one line: the JSON answer, or nothing at all.

    The payload travels as hex, so the child's source is ASCII whatever the path holds, and it writes exactly the bytes
    the real child writes: UTF-8 and a newline.
    """
    lines = ["import sys, time", f"time.sleep({delay!r})"]
    if answer is None:
        lines.append("pass")
    else:
        payload = json.dumps(answer, ensure_ascii=False).encode("utf-8") + b"\n"
        lines.append(f"sys.stdout.buffer.write(bytes.fromhex({payload.hex()!r}))")
        lines.append("sys.stdout.buffer.flush()")
    return "\n".join(lines) + "\n"


class _Children:
    """The fake starter: records every child it starts, so a test can prove one was waited for or killed."""

    def __init__(self, script: str) -> None:
        self.script = script
        self.started: list[subprocess.Popen] = []

    def __call__(self, command: list[str]) -> subprocess.Popen:
        child = subprocess.Popen(
            [sys.executable, "-c", self.script],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.started.append(child)
        return child


def _picker(children: _Children, *, timeout: float = 30.0) -> folder_picker.FolderPicker:
    return folder_picker.FolderPicker(start=children, timeout=timeout)


def _wait_until(predicate: Callable[[], bool], *, timeout: float = 20.0) -> None:
    """Wait for a condition another thread brings about; a test never guesses how long it takes."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("the condition never came about")


def _start_server(home: Path) -> dict[str, Any]:
    """The real API in a thread, on a throw-away database, signed in."""
    db_path = home / "database" / "agi-maestro.db"
    initialize(db_path)
    api.ensure_token(home)
    started = api.start_server(home=home, db_path=db_path)
    return {"home": home, "db": db_path, "server": started, "cookie": _cookie(started),
            "token": api.read_token(home)}


@pytest.fixture()
def server(tmp_path: Path) -> Any:
    environment = _start_server(tmp_path)
    try:
        yield environment
    finally:
        environment["server"].stop()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def _repo(path: Path) -> Path:
    """A throw-away Git repository with one commit."""
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-q", "-m", "first")
    return path


def _project(db_path: Path, key: str, repo: Path) -> None:
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, 'ag-1')",
            (key, key, str(repo)),
        )
        conn.commit()


# --- the child's command line -----------------------------------------------------------------------------------------

def test_the_child_is_this_modules_own_interpreter() -> None:
    """One command line everywhere: this program's module, and the start folder and title as arguments."""
    command = folder_picker.picker_command("C:/GitHub/App", "Choose the repository")

    assert command[:4] == [osplatform.windowless_python(), "-P", "-m", "agi_maestro.folder_picker"]
    assert command[4:] == ["--start", "C:/GitHub/App", "--title", "Choose the repository"]


def test_windows_runs_the_child_under_pythonw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`python.exe` gets its `pythonw.exe` sibling, so no console window flashes beside the folder window."""
    console = tmp_path / "python.exe"
    windowless = tmp_path / "pythonw.exe"
    console.write_bytes(b"")
    windowless.write_bytes(b"")
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform.sys, "executable", str(console))

    assert folder_picker.picker_command("", "")[0] == str(windowless)

    windowless.unlink()
    assert folder_picker.picker_command("", "")[0] == str(console)  # no sibling: the console interpreter is what is left


def test_a_child_that_prints_nothing_is_failed() -> None:
    assert folder_picker.answer_of(0, b"") == {"status": "UNAVAILABLE", "reason": "FAILED"}
    assert folder_picker.answer_of(1, b"Traceback (most recent call last):\n") == {
        "status": "UNAVAILABLE",
        "reason": "FAILED",
    }
    assert folder_picker.answer_of(0, b'{"status": "UNAVAILABLE", "reason": "WAT"}\n') == {
        "status": "UNAVAILABLE",
        "reason": "FAILED",
    }


def test_the_answer_keeps_every_letter_of_a_path() -> None:
    """The child writes UTF-8 and the answer is decoded as UTF-8: a path is never mangled."""
    raw = json.dumps({"status": "PICKED", "path": "C:\\Büro über\\Proje"}, ensure_ascii=False).encode("utf-8")

    assert folder_picker.answer_of(0, raw) == {"status": "PICKED", "path": "C:\\Büro über\\Proje"}


# --- the picker itself ------------------------------------------------------------------------------------------------

def test_the_picker_answers_the_path_the_child_printed() -> None:
    children = _Children(_script({"status": "PICKED", "path": "/tmp/the repo"}))

    answer = _picker(children).pick(start="/tmp", title="Pick one")

    assert answer == {"status": "PICKED", "path": "/tmp/the repo"}
    assert children.started[0].poll() is not None


def test_the_picker_answers_a_cancellation() -> None:
    answer = _picker(_Children(_script({"status": "CANCELLED"}))).pick()

    assert answer == {"status": "CANCELLED"}


def test_a_second_pick_while_the_window_is_open_is_busy() -> None:
    children = _Children(_script({"status": "CANCELLED"}, delay=2.0))
    picker = _picker(children)
    answers: list[dict[str, Any]] = []
    thread = threading.Thread(target=lambda: answers.append(picker.pick()), daemon=True)
    thread.start()
    _wait_until(picker.busy)

    with pytest.raises(folder_picker.PickerBusy):
        picker.pick()

    thread.join(20)
    assert answers == [{"status": "CANCELLED"}]


def test_a_window_that_outlives_the_limit_is_closed() -> None:
    """Five minutes is the promise; a test makes it a moment. The child is killed, and the answer says TIMEOUT."""
    children = _Children(_script(None, delay=30.0))
    picker = _picker(children, timeout=0.2)

    answer = picker.pick()

    assert answer == {"status": "UNAVAILABLE", "reason": "TIMEOUT"}
    assert children.started[0].poll() is not None


def test_closing_the_picker_kills_the_window() -> None:
    children = _Children(_script(None, delay=30.0))
    picker = _picker(children, timeout=60)
    answers: list[dict[str, Any]] = []
    thread = threading.Thread(target=lambda: answers.append(picker.pick()), daemon=True)
    thread.start()
    _wait_until(picker.busy)

    picker.close()
    thread.join(20)

    assert children.started[0].poll() is not None
    assert answers == [{"status": "UNAVAILABLE", "reason": "FAILED"}]


def test_the_guard_stops_the_child_before_it_opens_anything(tmp_path: Path) -> None:
    """The child the suite starts sees `AGI_MAESTRO_NO_FOLDER_WINDOW` and opens no window at all.

    `tests/conftest.py` fails a test that reaches `start_child`; this proves the other half — a child that was started
    anyway answers ``UNAVAILABLE FAILED`` instead of showing a dialog on the machine running the tests.
    """
    environment = dict(os.environ)
    environment[folder_picker.NO_WINDOW_ENV] = "1"
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    completed = subprocess.run(
        [sys.executable, "-m", "agi_maestro.folder_picker", "--start", str(tmp_path), "--title", "Pick"],
        capture_output=True,
        env=environment,
        timeout=120,
    )

    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout.decode("utf-8")) == {"status": "UNAVAILABLE", "reason": "FAILED"}


# --- POST /ui/api/folders/pick ----------------------------------------------------------------------------------------

@pytest.fixture()
def picker(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    """A factory for the picker the route uses, and the fake starter behind it, so no window is ever opened."""
    def install(script: str, *, timeout: float = 30.0) -> tuple[folder_picker.FolderPicker, _Children]:
        children = _Children(script)
        installed = folder_picker.FolderPicker(start=children, timeout=timeout)
        monkeypatch.setattr(folder_picker, "PICKER", installed)
        return installed, children

    return install


def test_the_pick_route_answers_the_path(server: dict[str, Any], picker: Callable[..., Any]) -> None:
    picker(_script({"status": "PICKED", "path": "C:\\Büro über"}))

    status, body = _gui_post(
        server["server"], "/ui/api/folders/pick", {"start": "C:\\", "title": "Pick"}, cookie=server["cookie"]
    )

    assert status == 200, body
    assert body == {"status": "PICKED", "path": "C:\\Büro über"}


def test_the_pick_route_passes_the_start_and_the_title_to_the_child(
    server: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    commands: list[list[str]] = []

    def start(command: list[str]) -> subprocess.Popen:
        commands.append(list(command))
        return subprocess.Popen([sys.executable, "-c", _script({"status": "CANCELLED"})],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    monkeypatch.setattr(folder_picker, "PICKER", folder_picker.FolderPicker(start=start, timeout=30))

    status, body = _gui_post(
        server["server"], "/ui/api/folders/pick", {"start": "/home/me", "title": "Choose"}, cookie=server["cookie"]
    )

    assert status == 200 and body == {"status": "CANCELLED"}
    assert commands[0][-4:] == ["--start", "/home/me", "--title", "Choose"]


def test_the_pick_route_answers_unavailable_and_why(server: dict[str, Any], picker: Callable[..., Any]) -> None:
    picker(_script({"status": "UNAVAILABLE", "reason": "NO_DIALOG"}))

    status, body = _gui_post(server["server"], "/ui/api/folders/pick", {}, cookie=server["cookie"])

    assert status == 200
    assert body == {"status": "UNAVAILABLE", "reason": "NO_DIALOG"}


def test_a_second_pick_is_409_busy(server: dict[str, Any], picker: Callable[..., Any]) -> None:
    installed, _children = picker(_script({"status": "CANCELLED"}, delay=2.0), timeout=60)
    first: list[Any] = []
    thread = threading.Thread(
        target=lambda: first.append(
            _gui_post(server["server"], "/ui/api/folders/pick", {}, cookie=server["cookie"])
        ),
        daemon=True,
    )
    thread.start()
    _wait_until(installed.busy)

    status, body = _gui_post(server["server"], "/ui/api/folders/pick", {}, cookie=server["cookie"])

    assert status == 409, body
    assert body["error"] == "busy" and body["status"] == 409
    thread.join(20)
    assert first and first[0][0] == 200


def test_the_window_does_not_hold_the_rest_of_the_api(server: dict[str, Any], picker: Callable[..., Any]) -> None:
    """The listener serves requests in threads: another request answers while the window is open."""
    installed, _children = picker(_script({"status": "CANCELLED"}, delay=2.0), timeout=60)
    result: list[Any] = []
    thread = threading.Thread(
        target=lambda: result.append(
            _gui_post(server["server"], "/ui/api/folders/pick", {}, cookie=server["cookie"])
        ),
        daemon=True,
    )
    thread.start()
    _wait_until(installed.busy)

    started = time.monotonic()
    status, body = _get(server["server"], "/ui/api/folders", cookie=server["cookie"])
    elapsed = time.monotonic() - started

    assert status == 200, body
    assert elapsed < 5, "the folder read waited for the folder window"
    thread.join(20)


def test_the_pick_route_needs_a_gui_session(server: dict[str, Any]) -> None:
    status, _, raw = _request(server["server"], "POST", "/ui/api/folders/pick",
                              headers={"Origin": _origin(server["server"]), "X-AGI-Maestro": "1"},
                              body=b"{}")
    assert status == 401, raw
    # The bearer token of `/api/v1` never reaches a `/ui/api` route.
    status, _, _ = _request(server["server"], "POST", "/ui/api/folders/pick",
                            token=server["token"],
                            headers={"Origin": _origin(server["server"]), "X-AGI-Maestro": "1"},
                            body=b"{}")
    assert status == 401


def test_the_pick_route_needs_the_same_origin_and_the_header(server: dict[str, Any]) -> None:
    status, _, _ = _request(server["server"], "POST", "/ui/api/folders/pick", cookie=server["cookie"],
                            headers={"X-AGI-Maestro": "1"}, body=b"{}")
    assert status == 403
    status, _, _ = _request(server["server"], "POST", "/ui/api/folders/pick", cookie=server["cookie"],
                            headers={"Origin": _origin(server["server"])}, body=b"{}")
    assert status == 403


# --- engine stop ------------------------------------------------------------------------------------------------------

def test_engine_stop_kills_the_window_instead_of_waiting(
    tmp_path: Path, picker: Callable[..., Any]
) -> None:
    """`engine stop` closes the child rather than waiting for somebody to close the window."""
    installed, children = picker(_script(None, delay=30.0), timeout=120)
    running = _start_server(tmp_path)
    try:
        thread = threading.Thread(
            target=lambda: _gui_post(running["server"], "/ui/api/folders/pick", {}, cookie=running["cookie"]),
            daemon=True,
        )
        thread.start()
        _wait_until(installed.busy)

        started = time.monotonic()
        running["server"].stop()
        elapsed = time.monotonic() - started
        thread.join(20)
    finally:
        running["server"].stop()

    assert elapsed < 10, "`engine stop` waited for the folder window"
    assert installed.busy() is False, "the picker still holds a window after the Engine stopped"
    assert children.started and children.started[0].poll() is not None, "the window outlived the Engine"


# --- GET /ui/api/folders ----------------------------------------------------------------------------------------------

def _folder(path: Path, name: str | None = None) -> Path:
    folder = path / (name or path.name)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def test_the_folder_list_is_folders_only_sorted_and_without_the_hidden_ones(
    server: dict[str, Any], tmp_path: Path
) -> None:
    root = tmp_path / "tree"
    for name in ("beta", "Alpha", "gamma"):
        _folder(root, name)
    (root / ".hidden").mkdir()
    (root / "a-file.txt").write_text("x", encoding="utf-8")
    _folder(root, "with-git")
    (root / "with-git" / ".git").mkdir()

    status, body = _get(server["server"], f"/ui/api/folders?path={root}", cookie=server["cookie"])

    assert status == 200, body
    assert [item["name"] for item in body["folders"]] == ["Alpha", "beta", "gamma", "with-git"]
    assert body["folders"][-1]["repo"] is True and body["folders"][0]["repo"] is False
    assert body["folders"][0]["path"] == str((root / "Alpha").resolve())
    assert body["path"] == str(root.resolve()) and body["parent"] == str(tmp_path.resolve())
    assert body["home"] == str(paths.user_home())
    assert body["roots"], "a picker needs somewhere to start"
    assert body["truncated"] is False


def test_the_folder_list_starts_at_home_and_stops_at_the_limit(
    server: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    for name in ("one", "two", "three"):
        _folder(home, name)
    monkeypatch.setattr(folder_picker, "MAX_FOLDERS", 2)
    monkeypatch.setattr(paths, "user_home", lambda env=None: home)

    status, body = _get(server["server"], "/ui/api/folders", cookie=server["cookie"])

    assert status == 200
    assert body["path"] == str(home.resolve())
    assert [item["name"] for item in body["folders"]] == ["one", "three"]
    assert body["truncated"] is True


def test_a_folder_that_cannot_be_read_is_400(server: dict[str, Any], tmp_path: Path) -> None:
    missing = tmp_path / "nope"

    status, body = _get(server["server"], f"/ui/api/folders?path={missing}", cookie=server["cookie"])

    assert status == 400
    assert body["status"] == 400
    assert "cannot be read" in body["error"] or "not a folder" in body["error"]


def test_the_folder_reads_need_a_gui_session(server: dict[str, Any]) -> None:
    for path in ("/ui/api/folders", "/ui/api/folders/describe?path=/tmp"):
        status, _, _ = _request(server["server"], "GET", path)
        assert status == 401, path
        status, _, _ = _request(server["server"], "GET", path, token=server["token"])
        assert status == 401, path


# --- GET /ui/api/folders/describe -------------------------------------------------------------------------------------

def test_describe_says_what_the_program_sees(server: dict[str, Any], tmp_path: Path) -> None:
    repo = _repo(tmp_path / "app")

    status, body = _get(server["server"], f"/ui/api/folders/describe?path={repo / 'README.md'}",
                        cookie=server["cookie"])

    assert status == 200, body
    assert body["exists"] is True and body["folder"] is False and body["repo"] is False
    assert body["suggested_name"] == "app"


def test_describe_names_the_repository_its_branch_and_its_key(server: dict[str, Any], tmp_path: Path) -> None:
    repo = _repo(tmp_path / "app")

    status, body = _get(server["server"], f"/ui/api/folders/describe?path={repo}", cookie=server["cookie"])

    assert status == 200, body
    assert (body["exists"], body["folder"], body["repo"]) == (True, True, True)
    assert body["repo_root"] == str(repo.resolve())
    assert body["branch"] == "main"
    assert body["suggested_key"] == "app" and body["suggested_name"] == "app"
    assert body["registered_as"] is None


def test_describe_suggests_a_key_no_other_project_has(server: dict[str, Any], tmp_path: Path) -> None:
    other = _repo(tmp_path / "one" / "app")
    _project(server["db"], "app", other)
    mine = _repo(tmp_path / "two" / "app")

    status, body = _get(server["server"], f"/ui/api/folders/describe?path={mine}", cookie=server["cookie"])

    assert status == 200
    assert body["suggested_key"] == "app-2"
    # The key is one `register` accepts, next to the project that has the plain one.
    assert body["suggested_key"] == cli.slug(body["suggested_key"])


def test_describe_says_which_project_a_repository_is_registered_as(
    server: dict[str, Any], tmp_path: Path
) -> None:
    repo = _repo(tmp_path / "app")
    _project(server["db"], "the-app", repo)

    status, body = _get(server["server"], f"/ui/api/folders/describe?path={repo}", cookie=server["cookie"])

    assert status == 200
    assert body["registered_as"] == "the-app"
    assert body["suggested_key"] == "the-app", "a registered repository keeps the key it has"


def test_describe_never_raises_for_a_path_that_is_not_there(server: dict[str, Any], tmp_path: Path) -> None:
    missing = tmp_path / "half" / "typed"

    status, body = _get(server["server"], f"/ui/api/folders/describe?path={missing}", cookie=server["cookie"])

    assert status == 200, body
    assert body["exists"] is False and body["folder"] is False and body["repo"] is False
    assert body["repo_root"] == "" and body["branch"] == ""
    assert body["suggested_key"] == "typed" and body["registered_as"] is None
