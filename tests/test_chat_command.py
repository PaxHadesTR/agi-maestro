"""`agimaestro chat`: the advisor CLI in this terminal, recorded as one session (ADR 0013 §3).

Every external effect is faked: the runner, the backend and the terminal. No test starts a real `claude`, `codex`,
`vibe` or `agy`, and none touches a real installation.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, cli, mcp_auth, paths
from agi_maestro.backends.claude import ClaudeBackend
from agi_maestro.backends.vibe import VibeBackend
from agi_maestro.cli_exit import NeedsHuman
from agi_maestro.db import initialize


# --- fakes ---------------------------------------------------------------------------------------------------------

class _RecordingRunner:
    """A stand-in for `subprocess.run`: records the argv and reads the private files while they exist.

    The MCP configuration file and the instructions file only exist during the run, so this is the one moment their
    content and the token they carry can be checked.
    """

    def __init__(self, *, db_path: Path | None = None, returncode: int = 0) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.db_path = db_path
        self.returncode = returncode
        self.config_paths: list[Path] = []
        self.config_documents: list[dict[str, Any]] = []
        self.token_checks: list[bool] = []
        self.instructions_paths: list[Path] = []
        self.instructions_texts: list[str] = []
        self.expires_at: list[str] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append((list(argv), dict(kwargs)))
        config = _flag_value(argv, "--mcp-config")
        if config is not None:
            path = Path(config)
            self.config_paths.append(path)
            document = json.loads(path.read_text(encoding="utf-8"))
            self.config_documents.append(document)
            if self.db_path is not None:
                token = document["mcpServers"]["agi-maestro"]["env"][mcp_auth.ENV_TOKEN]
                self.token_checks.append(mcp_auth.authenticate(self.db_path, token) is not None)
                self.expires_at = [str(row["expires_at"]) for row in mcp_auth.list_clients(self.db_path)]
        instructions = _flag_value(argv, "--append-system-prompt-file")
        if instructions is not None:
            path = Path(instructions)
            self.instructions_paths.append(path)
            self.instructions_texts.append(path.read_text(encoding="utf-8"))
        return subprocess.CompletedProcess(argv, self.returncode, stdout="", stderr="")


def _flag_value(argv: list[str], flag: str) -> str | None:
    for index, item in enumerate(argv):
        if item == flag and index + 1 < len(argv):
            return argv[index + 1]
    return None


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _terminal(monkeypatch: pytest.MonkeyPatch, *, tty: bool) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], *, tty: bool = True) -> Path:
    """A throw-away database, data directory and config file, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(paths, "config_path", lambda env=None: tmp_path / "config" / "config.toml")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    _terminal(monkeypatch, tty=tty)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


# --- a FLAG backend: token, private files, the interactive argv, the session row ------------------------------------

def test_chat_for_a_flag_backend_issues_and_revokes_a_token_and_records_the_session(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)
    runner = _RecordingRunner(db_path=db, returncode=7)
    # The real clock, not a fixed date: the token is authenticated during the run against the real time, so a fixed
    # start would expire it twelve hours after that date and the test would start failing on its own.
    moment = datetime.now(timezone.utc).replace(microsecond=0)

    session = advisor.chat(
        db_path=db,
        app_home=tmp_path,
        config={"advisor": {"backend": "claude", "model": "opus"}},
        runner=runner,
        backend=ClaudeBackend(executable="/opt/bin/claude"),
        executable="/opt/bin/claude",
        cwd=tmp_path,
        now=moment,
    )

    # The interactive argv ran in the foreground, in the current directory, as the advisor.
    argv, kwargs = runner.calls[0]
    assert argv[:3] == ["/opt/bin/claude", "--model", "opus"]
    assert kwargs["env"]["AGI_MAESTRO_ROLE"] == "advisor"
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["stdin"] is None and kwargs["stdout"] is None and kwargs["stderr"] is None
    assert kwargs["shell"] is False

    # The token was live during the run, and revoked after it.
    assert runner.token_checks == [True]
    assert mcp_auth.active_kinds(db) == frozenset()
    rows = mcp_auth.list_clients(db)
    assert [row["kind"] for row in rows] == ["advisor-session"]
    assert rows[0]["revoked_at"] is not None
    # A session is a working day, not a turn: the token expires twelve hours after it started.
    assert datetime.fromisoformat(runner.expires_at[0]) == moment + timedelta(hours=advisor.CHAT_TOKEN_HOURS)

    # The private MCP configuration and the instructions file existed during the run and are gone after it.
    assert runner.config_paths and not runner.config_paths[0].exists()
    assert runner.instructions_paths and not runner.instructions_paths[0].exists()
    assert "AGI Maestro advisor" in runner.instructions_texts[0]
    document = runner.config_documents[0]
    assert document["mcpServers"]["agi-maestro"]["command"] == sys.executable
    assert document["mcpServers"]["agi-maestro"]["args"] == ["-P", "-m", "agi_maestro", "mcp-serve"]

    # One row per session, with the CLI's own exit code.
    assert session.exit_code == 7
    assert (session.backend, session.model) == ("claude", "opus")
    assert session.cwd == str(tmp_path)
    assert session.ended_at is not None
    stored = advisor.get_session(db, session.session_id)
    assert stored is not None
    assert (stored.backend, stored.model, stored.exit_code) == ("claude", "opus", 7)
    assert advisor.list_sessions(db)[0].session_id == session.session_id


def test_chat_revokes_the_token_and_deletes_the_files_when_the_cli_cannot_start(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)
    seen: dict[str, Any] = {}

    def refuse(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen["config"] = _flag_value(argv, "--mcp-config")
        raise OSError("the executable is not there")

    with pytest.raises(SystemExit) as raised:
        advisor.chat(
            db_path=db,
            app_home=tmp_path,
            config={"advisor": {"backend": "claude"}},
            runner=refuse,
            backend=ClaudeBackend(executable="/opt/bin/claude"),
            executable="/opt/bin/claude",
            cwd=tmp_path,
        )

    assert raised.value.code == 1
    assert mcp_auth.active_kinds(db) == frozenset()  # the token is revoked even when the CLI never started
    assert seen["config"] is not None and not Path(seen["config"]).exists()
    assert advisor.list_sessions(db) == []  # no session ran, so none is recorded


def test_chat_uses_the_configured_advisor_unless_the_command_line_names_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)
    runner = _RecordingRunner(db_path=db)

    session = advisor.chat(
        db_path=db,
        app_home=tmp_path,
        config={"advisor": {"backend": "claude", "model": "opus"}},
        backend_name="claude",
        model="sonnet",
        runner=runner,
        backend=ClaudeBackend(executable="/opt/bin/claude"),
        executable="/opt/bin/claude",
        cwd=tmp_path,
    )

    assert session.model == "sonnet"
    assert runner.calls[0][0][:3] == ["/opt/bin/claude", "--model", "sonnet"]


# --- a REGISTRATION backend ----------------------------------------------------------------------------------------

def test_chat_for_a_registration_backend_without_a_registration_exits_three(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)
    runner = _RecordingRunner()

    with pytest.raises(NeedsHuman) as raised:
        advisor.chat(
            db_path=db,
            app_home=tmp_path,
            config={"advisor": {"backend": "vibe"}},
            runner=runner,
            backend=VibeBackend(executable="/opt/bin/vibe"),
            executable="/opt/bin/vibe",
            cwd=tmp_path,
        )

    assert raised.value.code == 3
    assert "agimaestro mcp register --client vibe" in str(raised.value)
    assert runner.calls == []
    assert advisor.list_sessions(db) == []


def test_chat_for_a_registration_backend_runs_the_interactive_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)
    mcp_auth.issue_token(db, name="vibe", kind="vibe")
    runner = _RecordingRunner(returncode=0)

    session = advisor.chat(
        db_path=db,
        app_home=tmp_path,
        config={"advisor": {"backend": "vibe"}},
        runner=runner,
        backend=VibeBackend(executable="/opt/bin/vibe"),
        executable="/opt/bin/vibe",
        cwd=tmp_path,
    )

    argv, kwargs = runner.calls[0]
    assert argv[0] == "/opt/bin/vibe"
    assert "AGI Maestro advisor" in argv[1]  # the instructions open the prompt
    assert kwargs["env"]["AGI_MAESTRO_ROLE"] == "advisor"
    assert session.exit_code == 0
    # A registration backend gets no token of its own: its registration carries one.
    assert [row["kind"] for row in mcp_auth.list_clients(db)] == ["vibe"]


# --- the refusals --------------------------------------------------------------------------------------------------

def test_chat_without_a_terminal_exits_three_and_names_ask(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=False)
    runner = _RecordingRunner()

    with pytest.raises(NeedsHuman) as raised:
        advisor.chat(
            db_path=db,
            app_home=tmp_path,
            config={"advisor": {"backend": "claude"}},
            runner=runner,
            backend=ClaudeBackend(executable="/opt/bin/claude"),
            executable="/opt/bin/claude",
            cwd=tmp_path,
        )

    assert raised.value.code == 3
    assert "interactive terminal" in str(raised.value)
    assert "agimaestro ask" in str(raised.value)
    assert runner.calls == []


def test_chat_without_an_advisor_exits_three_and_names_setup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _terminal(monkeypatch, tty=True)

    with pytest.raises(NeedsHuman) as raised:
        advisor.chat(db_path=db, app_home=tmp_path, config={}, runner=_RecordingRunner(), cwd=tmp_path)

    assert raised.value.code == 3
    assert "no advisor is set: run `agimaestro setup`" in str(raised.value)


# --- the command ---------------------------------------------------------------------------------------------------

def test_chat_command_exits_with_the_cli_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["chat"])
    session = advisor.AdvisorSession(session_id="CHAT-1", started_at="2026-11-29T10:00:00+00:00",
                                     ended_at="2026-11-29T10:05:00+00:00", backend="claude", model="opus",
                                     exit_code=5, cwd=str(tmp_path))
    monkeypatch.setattr(advisor, "chat", lambda **kwargs: session)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 5


def test_chat_command_json_prints_the_documented_shape(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["chat", "--json"])
    session = advisor.AdvisorSession(session_id="CHAT-1", started_at="2026-11-29T10:00:00+00:00",
                                     ended_at="2026-11-29T10:05:00+00:00", backend="claude", model="opus",
                                     exit_code=0, cwd=str(tmp_path))
    monkeypatch.setattr(advisor, "chat", lambda **kwargs: session)

    cli.main()

    assert json.loads(capsys.readouterr().out) == {
        "session_id": "CHAT-1",
        "backend": "claude",
        "model": "opus",
        "exit_code": 0,
        "started_at": "2026-11-29T10:00:00+00:00",
        "ended_at": "2026-11-29T10:05:00+00:00",
        "cwd": str(tmp_path),
    }


def test_chat_command_passes_the_backend_and_model_overrides(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["chat", "--backend", "codex", "--model", "gpt-6-luna"])
    seen: dict[str, Any] = {}

    def fake_chat(**kwargs: Any) -> advisor.AdvisorSession:
        seen.update(kwargs)
        return advisor.AdvisorSession(session_id="CHAT-1", started_at="t", ended_at="t", backend="codex",
                                      model="gpt-6-luna", exit_code=0, cwd=str(tmp_path))

    monkeypatch.setattr(advisor, "chat", fake_chat)

    cli.main()

    assert seen["backend_name"] == "codex" and seen["model"] == "gpt-6-luna"


def test_chat_command_without_an_advisor_exits_three(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["chat"], tty=True)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3


def test_chat_command_without_a_terminal_exits_three(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["chat"], tty=False)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3


def test_the_interactive_run_keeps_the_console(tmp_path: Path) -> None:
    """CREATE_NO_WINDOW would detach the advisor CLI from this console on Windows: an interactive chat never gets it."""
    seen: dict[str, Any] = {}

    def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0)

    assert advisor._run_interactive(["advisor-cli"], workdir=tmp_path, runner=runner) == 0
    assert "creationflags" not in seen and "startupinfo" not in seen
    assert seen["stdin"] is None and seen["stdout"] is None and seen["stderr"] is None
    assert seen["env"][advisor.ENV_ROLE] == advisor.ROLE_ADVISOR
