"""`mcp register --client vibe|agy` (ADR 0013 §2): the exact argv, with remove-before-add.

Both CLIs attach a server only through their own registration, so the advisor needs one. The client CLIs are faked
through the module-level seams (`cli.MCP_CLIENT_BACKEND`, `cli.MCP_CLIENT_RUNNER`), so no test starts `vibe` or `agy`.
"""

from __future__ import annotations

import builtins
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, mcp_auth, paths
from agi_maestro.agy_adapter import AntigravityCliAdapter
from agi_maestro.backends.agy import AgyBackend
from agi_maestro.backends.base import McpAttachData
from agi_maestro.backends.vibe import VibeBackend
from agi_maestro.db import initialize


class _RecordingRunner:
    """A stand-in for `subprocess.run`: records every argv list and never starts a client CLI."""

    def __init__(self, *, fail_on: str | None = None, stderr: str = "") -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.fail_on = fail_on
        self.stderr = stderr

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append((list(argv), dict(kwargs)))
        failed = self.fail_on is not None and self.fail_on in argv
        return subprocess.CompletedProcess(argv, 1 if failed else 0, stdout="",
                                           stderr=self.stderr if failed else "")

    @property
    def argvs(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls]


@pytest.fixture(autouse=True)
def _restore_routing_store() -> Any:
    """`cli.main()` pins the routing store for the process; put the previous one back afterwards."""
    from agi_maestro import model_registry

    before = model_registry._configured_store
    yield
    model_registry._configured_store = before


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], *, tty: bool = True,
         typed: str = "y") -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "MCP_CONFIG_PATH", tmp_path / "gemini" / "config" / "mcp_config.json")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": typed)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _fake_client_cli(monkeypatch: pytest.MonkeyPatch, runner: _RecordingRunner,
                     backends: dict[str, Any] | None = None) -> None:
    monkeypatch.setattr(cli, "MCP_CLIENT_RUNNER", runner)
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: (backends or {}).get(kind))


def _vibe_backend() -> VibeBackend:
    return VibeBackend(executable="/opt/bin/vibe")


# The backend resolves its executable as a Path, so the argv carries the platform's spelling of it.
VIBE_EXE = str(Path("/opt/bin/vibe"))
SENTINEL_EXE = str(Path("/opt/bin/sentinel"))


def _agy_backend(tmp_path: Path) -> tuple[AgyBackend, Path]:
    """An agy backend whose CLI lives outside PATH, as it does on Windows."""
    exe = tmp_path / "Antigravity" / "agy.exe"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_text("", encoding="utf-8")
    return AgyBackend(adapter=AntigravityCliAdapter(executable_override=str(exe))), exe.resolve()


def test_register_vibe_runs_remove_then_add_with_the_exact_argv(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # The exact argv of an installation without a configuration file of its own: the next test covers one with it.
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner, {"vibe": _vibe_backend()})
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"])

    cli.main()

    assert len(runner.calls) == 2
    remove, add = runner.argvs
    assert remove == [VIBE_EXE, "mcp", "remove", "agi-maestro"]
    assert add[:8] == [VIBE_EXE, "mcp", "add", "agi-maestro", "--transport", "stdio",
                       "--command", sys.executable]
    # One token per value: Vibe takes a separate "-m" for an option and refuses the command.
    assert add[8:12] == ["--arg=-P", "--arg=-m", "--arg=agi_maestro", "--arg=mcp-serve"]
    assert add[12] == f"--env=AGI_MAESTRO_HOME={tmp_path}"
    assert add[13] == f"--env=AGI_MAESTRO_DB={paths.database_path(tmp_path)}"
    assert add[14] == f"--env=AGI_MAESTRO_CONFIG={paths.config_path()}"
    assert add[15] == f"--env=PYTHONPATH={paths.import_root()}"
    assert add[16].startswith(f"--env={mcp_auth.ENV_TOKEN}=agm_")
    assert len(add) == 17
    token = add[16].split("=", 2)[2]
    assert mcp_auth.authenticate(db, token) is not None
    assert [row["kind"] for row in mcp_auth.list_clients(db)] == ["vibe"]
    for argv, kwargs in runner.calls:
        assert isinstance(argv, list)  # an argument list, never a shell string
        assert kwargs["shell"] is False
    assert token not in capsys.readouterr().out


def test_register_agy_puts_the_flags_before_the_name(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # The exact argv of an installation without a configuration file of its own: the next test covers one with it.
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)
    runner = _RecordingRunner()
    backend, exe = _agy_backend(tmp_path)
    _fake_client_cli(monkeypatch, runner, {"agy": backend})
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "agy", "--name", "workstation"])

    cli.main()

    assert len(runner.calls) == 2
    remove, add = runner.argvs
    assert remove == [str(exe), "mcp", "remove", "agi-maestro"]
    assert add[:3] == [str(exe), "mcp", "add"]
    assert add[3:5] == ["--env", f"AGI_MAESTRO_HOME={tmp_path}"]
    assert add[5:7] == ["--env", f"AGI_MAESTRO_DB={paths.database_path(tmp_path)}"]
    assert add[7:9] == ["--env", f"AGI_MAESTRO_CONFIG={paths.config_path()}"]
    assert add[9:11] == ["--env", f"PYTHONPATH={paths.import_root()}"]
    assert add[11] == "--env"
    assert add[12].startswith(f"{mcp_auth.ENV_TOKEN}=agm_")
    assert add[13:] == ["agi-maestro", "--", sys.executable, "-P", "-m", "agi_maestro", "mcp-serve"]
    token = add[12].split("=", 1)[1]
    assert mcp_auth.authenticate(db, token) is not None
    rows = mcp_auth.list_clients(db)
    assert [(row["name"], row["kind"]) for row in rows] == [("workstation", "agy")]
    assert token not in capsys.readouterr().out


def test_register_vibe_passes_the_configuration_file_on_when_one_is_set(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "elsewhere" / "config.toml"
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner, {"vibe": _vibe_backend()})
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"])

    cli.main()

    _remove, add = runner.argvs
    assert f"--env=AGI_MAESTRO_CONFIG={config.resolve()}" in add


def test_register_agy_resolves_the_executable_through_its_backend_not_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _RecordingRunner()
    backend, exe = _agy_backend(tmp_path)
    monkeypatch.setattr(cli, "MCP_CLIENT_RUNNER", runner)
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: None)  # agy is not on PATH
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: backend)
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "agy"])

    cli.main()

    remove, add = runner.argvs
    assert remove[0] == str(exe)
    assert add[0] == str(exe)


class _SentinelBackend:
    """A backend whose registration argv is unmistakable: `cli.py` must use it, not a copy of its own."""

    def advisor_executable(self) -> Path:
        return Path("/opt/bin/sentinel")

    def advisor_registration_command(self, executable: str, name: str, mcp: McpAttachData) -> list[str]:
        return ["sentinel", "add", name, mcp.command, *mcp.args]


def test_register_builds_the_argv_with_the_backends_own_registration_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner, {"vibe": _SentinelBackend()})
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"])

    cli.main()

    remove, add = runner.argvs
    assert remove == [SENTINEL_EXE, "mcp", "remove", "agi-maestro"]
    assert add == ["sentinel", "add", "agi-maestro", sys.executable, "-P", "-m", "agi_maestro", "mcp-serve"]


def test_register_vibe_fails_clearly_when_the_cli_is_missing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: VibeBackend(executable=""))
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    captured = capsys.readouterr()
    assert "vibe" in captured.err and captured.out == ""
    assert mcp_auth.list_clients(db) == []  # no token was issued


def test_register_agy_fails_clearly_when_the_cli_is_missing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    missing = AgyBackend(adapter=AntigravityCliAdapter(executable_override=str(tmp_path / "missing-agy.exe")))
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: missing)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "agy"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    captured = capsys.readouterr()
    assert "agy" in captured.err and captured.out == ""
    assert mcp_auth.list_clients(db) == []


def test_a_failed_vibe_write_revokes_the_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    runner = _RecordingRunner(fail_on="add", stderr="the client refused the entry")
    _fake_client_cli(monkeypatch, runner, {"vibe": _vibe_backend()})
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    rows = mcp_auth.list_clients(db)
    assert len(rows) == 1 and rows[0]["revoked_at"] is not None
    captured = capsys.readouterr()
    assert "revoked" in captured.err
    assert "agm_" not in captured.out + captured.err


def test_register_vibe_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner, {"vibe": _vibe_backend()})
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "vibe"], tty=False)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert runner.calls == []
    assert mcp_auth.list_clients(db) == []


def test_the_new_kinds_are_registerable_and_stored(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)

    assert {"vibe", "agy"} <= set(mcp_auth.REGISTERABLE_KINDS)
    assert {"vibe", "agy"} <= set(mcp_auth.CLIENT_KINDS)
    for kind in ("vibe", "agy"):
        mcp_auth.issue_token(db, name=f"client-{kind}", kind=kind)
    assert mcp_auth.active_kinds(db) == frozenset({"vibe", "agy"})
    assert sorted(row["kind"] for row in mcp_auth.list_clients(db)) == ["agy", "vibe"]
