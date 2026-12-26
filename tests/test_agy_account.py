"""The plan of the agy account, asked through agy's own protocol server (ADR 0026 §3). No test starts agy."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import agy_account

PRO = {"name": "Google AI Pro", "id": "g1-pro-tier", "upgradeUri": "https://example.invalid/upgrade"}
KNOWS_TIER = {"agentCapabilities": {"_meta": {"antigravity": {"tier": True}}}}


class FakeServer:
    """A protocol server in memory: it answers each request line from ``results`` and records what it was sent."""

    def __init__(self, results: dict[str, Any], *, stays: bool = False, noise: list[str] | None = None) -> None:
        self.results = results
        self.stays = stays
        self.requests: list[dict[str, Any]] = []
        self.killed = False
        self.pid = 4242
        self._lines: list[bytes] = [line.encode() + b"\n" for line in noise or []]
        self._ready = threading.Condition()
        self._closed = False
        self.stdin = self
        self.stdout = self

    # stdin
    def write(self, data: bytes) -> None:
        request = json.loads(data)
        self.requests.append(request)
        if request["method"] in self.results:
            answer = {"jsonrpc": "2.0", "id": request["id"], **self.results[request["method"]]}
            with self._ready:
                self._lines.append(json.dumps(answer).encode() + b"\n")
                self._ready.notify_all()

    def flush(self) -> None:
        return None

    def close(self) -> None:
        with self._ready:
            self._closed = True
            self._ready.notify_all()

    # stdout
    def __iter__(self) -> Any:
        while True:
            with self._ready:
                self._ready.wait_for(lambda: self._lines or self._closed, 10)
                if not self._lines:
                    return
                line = self._lines.pop(0)
            yield line

    # the process
    def wait(self, timeout: float | None = None) -> int:
        if self.stays and not self.killed:
            raise subprocess.TimeoutExpired("agy", timeout or 0)
        return 0


def _read(server: FakeServer, seen: dict[str, Any] | None = None, **kwargs: Any) -> str | None:
    def start(command: list[str], *, cwd: Path, env: Any) -> FakeServer:
        if seen is not None:
            seen.update(command=command, cwd=cwd, env=env, existed=Path(command[3]).is_dir() and cwd.is_dir())
        return server

    return agy_account.read_plan("agy", start=start, **kwargs)


def test_the_plan_is_the_name_the_server_gives_and_no_prompt_is_sent() -> None:
    server = FakeServer({"initialize": {"result": KNOWS_TIER},
                         "session/new": {"result": {"sessionId": "s", "_meta": {"antigravity": {"tier": PRO}}}}})
    assert _read(server) == "Google AI Pro"
    assert [request["method"] for request in server.requests] == ["initialize", "session/new"]
    assert server.requests[1]["params"]["mcpServers"] == []


def test_the_session_lives_in_a_folder_that_is_gone_afterwards() -> None:
    """A session is a saved conversation: in the user's own agy folder it would stay in their list of conversations."""
    seen: dict[str, Any] = {}
    server = FakeServer({"initialize": {"result": KNOWS_TIER},
                         "session/new": {"result": {"_meta": {"antigravity": {"tier": PRO}}}}})
    _read(server, seen, env={"PATH": "x"})
    assert seen["command"][:3] == ["agy", "acp", "--gemini-dir"]
    assert seen["existed"] and seen["env"] == {"PATH": "x"}
    assert not Path(seen["command"][3]).exists() and not seen["cwd"].exists()
    assert server.requests[1]["params"]["cwd"] == str(seen["cwd"])


def test_a_server_that_does_not_know_the_field_is_never_asked_for_a_session() -> None:
    server = FakeServer({"initialize": {"result": {"agentCapabilities": {}}}})
    assert _read(server) is None
    assert [request["method"] for request in server.requests] == ["initialize"]


@pytest.mark.parametrize("session", [
    {"error": {"code": -32000, "message": "Authentication required"}},
    {"result": {}},
    {"result": {"_meta": {"antigravity": {"tier": None}}}},
    {"result": {"_meta": "text"}},
    {"result": []},
])
def test_an_answer_without_a_plan_is_an_unknown_plan(session: dict[str, Any]) -> None:
    assert _read(FakeServer({"initialize": {"result": KNOWS_TIER}, "session/new": session})) is None


def test_other_messages_and_lines_that_are_not_json_are_passed_over() -> None:
    noise = ["Starting up...", "[1, 2]", json.dumps({"method": "session/update", "params": {}}),
             json.dumps({"id": 1, "method": "fs/read_text_file", "params": {}})]
    server = FakeServer({"initialize": {"result": KNOWS_TIER},
                         "session/new": {"result": {"_meta": {"antigravity": {"tier": PRO}}}}}, noise=noise)
    assert _read(server) == "Google AI Pro"


def test_a_silent_server_costs_the_deadline_and_no_more() -> None:
    begun = time.monotonic()
    assert _read(FakeServer({}), timeout=0.2) is None
    assert time.monotonic() - begun < 5


def test_a_server_that_does_not_leave_is_stopped_with_its_children(monkeypatch: pytest.MonkeyPatch) -> None:
    server = FakeServer({"initialize": {"result": KNOWS_TIER},
                         "session/new": {"result": {"_meta": {"antigravity": {"tier": PRO}}}}}, stays=True)
    monkeypatch.setattr(agy_account.osplatform, "kill_tree", lambda proc: setattr(proc, "killed", True))
    assert _read(server) == "Google AI Pro"
    assert server.killed


def test_a_server_that_cannot_be_started_is_an_unknown_plan() -> None:
    def start(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("agy")

    assert agy_account.read_plan("agy", start=start) is None


@pytest.mark.parametrize(("tier", "shown"), [
    (PRO, "Google AI Pro"),
    ({"name": "  Google  AI\nUltra ", "id": "g1-ultra-tier"}, "Google AI Ultra"),
    ({"name": "Antigravity", "id": "free-tier"}, "Free (Antigravity)"),
    ({"name": "Google AI Free", "id": "free-tier"}, "Google AI Free"),
    ({"id": "free-tier"}, "Free"),
    ({"id": "g1-pro-tier"}, None),
    ({"name": "x" * 61}, None),
    ({"name": "Pro\x1b[31m"}, None),
    ({"name": 7}, None),
    ("Pro", None),
    (True, None),
])
def test_what_a_plan_document_is_shown_as(tier: Any, shown: str | None) -> None:
    assert agy_account.plan_name(tier) == shown


def test_the_question_works_over_real_pipes(tmp_path: Path) -> None:
    """The same conversation with a small Python program in agy's place: the pipes, the reader and the exit are real."""
    script = tmp_path / "server.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        f"    results = {{'initialize': {KNOWS_TIER!r},\n"
        f"               'session/new': {{'_meta': {{'antigravity': {{'tier': {PRO!r}}}}}}}}}\n"
        "    print(json.dumps({'id': request['id'], 'result': results[request['method']]}), flush=True)\n",
        encoding="utf-8",
    )

    def start(command: list[str], *, cwd: Path, env: Any) -> Any:
        return subprocess.Popen([sys.executable, str(script)], cwd=str(cwd), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    assert agy_account.read_plan("agy", start=start) == "Google AI Pro"
