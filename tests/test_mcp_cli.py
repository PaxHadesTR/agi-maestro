"""ADR 0013 §4: `agimaestro mcp register` / `list` / `revoke`, and the advisor guard on human-only commands.

Every client CLI is faked through the module-level seams (`cli.MCP_CLIENT_WHICH`, `cli.MCP_CLIENT_RUNNER`), so no test
starts the real `claude` or `codex`. The Antigravity configuration goes to a temporary path.
"""

from __future__ import annotations

import builtins
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, mcp_auth, paths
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


def _fake_client_cli(monkeypatch: pytest.MonkeyPatch, runner: _RecordingRunner) -> None:
    monkeypatch.setattr(cli, "MCP_CLIENT_RUNNER", runner)
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: f"/opt/bin/{name}")


# --- register: Antigravity -----------------------------------------------------------------------------------------


def test_register_antigravity_writes_the_token_env_and_preserves_other_servers(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "antigravity"])
    config = cli.MCP_CONFIG_PATH
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(json.dumps({"mcpServers": {"other": {"url": "https://example.com/mcp"}}}), encoding="utf-8")

    cli.main()

    data = json.loads(config.read_text(encoding="utf-8"))
    assert set(data["mcpServers"]) == {"other", "agi-maestro"}
    assert data["mcpServers"]["other"] == {"url": "https://example.com/mcp"}
    entry = data["mcpServers"]["agi-maestro"]
    assert entry["command"] == sys.executable
    assert entry["args"] == ["-P", "-m", "agi_maestro", "mcp-serve"]
    assert entry["env"]["AGI_MAESTRO_HOME"] == str(tmp_path.resolve())
    assert str(paths.import_root()) in entry["env"]["PYTHONPATH"]
    token = entry["env"][mcp_auth.ENV_TOKEN]
    assert token.startswith("agm_")
    assert mcp_auth.authenticate(db, token) is not None  # the token in the file is the one that was issued
    out = capsys.readouterr().out
    assert token not in out  # never printed for a client whose configuration was written
    assert str(config) in out


def test_register_antigravity_rotates_an_existing_entry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "antigravity"])
    cli.main()
    first = json.loads(cli.MCP_CONFIG_PATH.read_text(encoding="utf-8"))["mcpServers"]["agi-maestro"]
    first_token = first["env"][mcp_auth.ENV_TOKEN]

    cli.main()

    second = json.loads(cli.MCP_CONFIG_PATH.read_text(encoding="utf-8"))["mcpServers"]["agi-maestro"]
    second_token = second["env"][mcp_auth.ENV_TOKEN]
    assert second_token != first_token
    assert mcp_auth.authenticate(db, first_token) is None
    assert mcp_auth.authenticate(db, second_token) is not None
    assert len(mcp_auth.list_clients(db)) == 2  # the old row stays, revoked


# --- register: Claude Code and Codex -------------------------------------------------------------------------------


def test_register_claude_code_runs_remove_then_add_with_the_exact_argv(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # The exact argv of an installation without a configuration file of its own.
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "claude-code"])

    cli.main()

    assert len(runner.calls) == 2
    remove, add = runner.argvs
    assert remove == ["/opt/bin/claude", "mcp", "remove", "--scope", "user", "agi-maestro"]
    assert add[:6] == ["/opt/bin/claude", "mcp", "add", "--scope", "user", "agi-maestro"]
    assert add[6:8] == ["-e", f"AGI_MAESTRO_HOME={tmp_path}"]
    # The database and the configuration are named as well: what an entry leaves out is inherited (ADR 0026 §1).
    assert add[8:10] == ["-e", f"AGI_MAESTRO_DB={paths.database_path(tmp_path)}"]
    assert add[10:12] == ["-e", f"AGI_MAESTRO_CONFIG={paths.config_path()}"]
    assert add[12:14] == ["-e", f"PYTHONPATH={paths.import_root()}"]
    assert add[14] == "-e"
    assert add[15].startswith(f"{mcp_auth.ENV_TOKEN}=agm_")
    assert add[16:] == ["--", sys.executable, "-P", "-m", "agi_maestro", "mcp-serve"]
    token = add[15].split("=", 1)[1]
    assert mcp_auth.authenticate(db, token) is not None
    for argv, kwargs in runner.calls:
        assert isinstance(argv, list)  # an argument list, never a shell string
        assert kwargs["shell"] is False
    assert token not in capsys.readouterr().out


def test_register_codex_runs_remove_then_add_with_the_exact_argv(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # The exact argv of an installation without a configuration file of its own.
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "codex", "--name", "workstation"])

    cli.main()

    assert len(runner.calls) == 2
    remove, add = runner.argvs
    assert remove == ["/opt/bin/codex", "mcp", "remove", "agi-maestro"]
    assert add[:4] == ["/opt/bin/codex", "mcp", "add", "agi-maestro"]
    assert add[4:6] == ["--env", f"AGI_MAESTRO_HOME={tmp_path}"]
    assert add[6:8] == ["--env", f"AGI_MAESTRO_DB={paths.database_path(tmp_path)}"]
    assert add[8:10] == ["--env", f"AGI_MAESTRO_CONFIG={paths.config_path()}"]
    assert add[10:12] == ["--env", f"PYTHONPATH={paths.import_root()}"]
    assert add[12] == "--env"
    assert add[13].startswith(f"{mcp_auth.ENV_TOKEN}=agm_")
    assert add[14:] == ["--", sys.executable, "-P", "-m", "agi_maestro", "mcp-serve"]
    token = add[13].split("=", 1)[1]
    assert mcp_auth.authenticate(db, token) is not None
    rows = mcp_auth.list_clients(db)
    assert [(row["name"], row["kind"]) for row in rows] == [("workstation", "codex")]
    for argv, kwargs in runner.calls:
        assert isinstance(argv, list)
        assert kwargs["shell"] is False
    out = capsys.readouterr().out
    assert "workstation" in out and "agi-maestro" in out
    assert token not in out


def test_register_fails_clearly_when_the_client_cli_is_missing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A refusal is one redacted line on stderr, not a JSON document on stdout (docs/cli.md)."""
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: None)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "claude-code"])

    with pytest.raises(SystemExit) as exc:
        cli.run()

    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "claude" in captured.err and captured.err.startswith("ERROR: ")
    assert captured.out == ""  # stdout carries a document only under --json
    assert mcp_auth.list_clients(db) == []  # no token was issued


def test_register_that_fails_prints_one_document_under_json(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: None)
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "claude-code", "--json"])

    with pytest.raises(SystemExit) as exc:
        cli.run()

    assert exc.value.code == 1
    document = json.loads(capsys.readouterr().out)
    assert document["exit_code"] == 1 and "claude" in document["error"]


# --- register: generic ---------------------------------------------------------------------------------------------


def test_register_generic_prints_the_token_once_and_writes_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "generic"])

    cli.main()

    out = capsys.readouterr().out
    rows = mcp_auth.list_clients(db)
    assert len(rows) == 1 and rows[0]["kind"] == "generic"
    tokens = set(re.findall(r"agm_[A-Za-z0-9_-]+", out))
    assert len(tokens) == 1
    token = tokens.pop()
    assert mcp_auth.authenticate(db, token) is not None
    assert "mcp-serve" in out and mcp_auth.ENV_TOKEN in out
    assert not cli.MCP_CONFIG_PATH.exists()


def test_register_generic_json_prints_one_document(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "generic", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["client"] == "generic" and payload["name"] == "generic"
    assert payload["server_name"] == "agi-maestro"
    assert payload["token"].startswith("agm_")
    assert payload["command"] == [sys.executable, "-P", "-m", "agi_maestro", "mcp-serve"]
    assert payload["env"][mcp_auth.ENV_TOKEN] == payload["token"]


# --- register: the human-only gates --------------------------------------------------------------------------------


def test_register_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "generic"], tty=False)

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 3
    assert mcp_auth.list_clients(db) == []


def test_register_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "generic"], tty=True)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 3
    assert mcp_auth.list_clients(db) == []


def test_approve_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["approve", "--project", "alpha", "--run-id", "RUN-1"], tty=True)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(cli, "_apply_preview",
                        lambda project, run: [{"finding_id": "F-1", "severity": "HIGH", "model_independent": 1}])
    monkeypatch.setattr(cli, "authorize_execution",
                        lambda *a, **k: pytest.fail("the advisor must never authorize an execution"))

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 3


def test_a_failed_client_write_revokes_the_token(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    runner = _RecordingRunner(fail_on="add", stderr="the client refused the entry")
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "codex"])

    with pytest.raises(SystemExit) as exc:
        cli.run()

    assert exc.value.code == 1
    rows = mcp_auth.list_clients(db)
    assert len(rows) == 1 and rows[0]["revoked_at"] is not None
    captured = capsys.readouterr()
    assert "revoked" in captured.err
    assert "agm_" not in captured.out + captured.err


# --- list and revoke -----------------------------------------------------------------------------------------------


def test_mcp_list_json_shows_the_clients_and_never_the_token(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "list", "--json"])
    _, token = mcp_auth.issue_token(db, name="laptop", kind="codex")

    cli.main()

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert [row["name"] for row in payload["clients"]] == ["laptop"]
    assert payload["clients"][0]["kind"] == "codex"
    assert token not in out
    assert mcp_auth.hash_token(token) not in out
    assert "token_hash" not in out


def test_mcp_list_text_shows_the_columns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "list"])
    mcp_auth.issue_token(db, name="laptop", kind="codex")

    cli.main()

    out = capsys.readouterr().out
    for column in ("name", "kind", "created", "last used", "expires", "revoked"):
        assert column in out
    assert "laptop" in out and "codex" in out


def test_mcp_list_says_when_nothing_is_registered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["mcp", "list"])

    cli.main()

    assert "No MCP clients are registered" in capsys.readouterr().out


def test_mcp_revoke_revokes_the_client_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "laptop"], tty=False)
    _, token = mcp_auth.issue_token(db, name="laptop", kind="generic")
    assert mcp_auth.authenticate(db, token) is not None

    cli.main()

    assert mcp_auth.authenticate(db, token) is None
    assert "Revoked 1 MCP client(s)" in capsys.readouterr().out


def test_mcp_revoke_json_reports_the_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "laptop", "--json"], tty=False)
    mcp_auth.issue_token(db, name="laptop", kind="generic")

    cli.main()

    assert json.loads(capsys.readouterr().out) == {"client": "laptop", "revoked": 1}


def test_mcp_revoke_says_when_the_name_is_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "nobody"])

    cli.main()

    assert "No MCP client is named 'nobody'" in capsys.readouterr().out


def test_registering_multiple_clients_in_sequence_keeps_all_four_tokens_active(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.agy_adapter import AntigravityCliAdapter
    from agi_maestro.backends.agy import AgyBackend
    from agi_maestro.backends.vibe import VibeBackend

    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    agy_exe = tmp_path / "Antigravity" / "agy.exe"
    agy_exe.parent.mkdir(parents=True, exist_ok=True)
    agy_exe.write_text("", encoding="utf-8")
    backends = {
        "vibe": VibeBackend(executable="/opt/bin/vibe"),
        "agy": AgyBackend(adapter=AntigravityCliAdapter(executable_override=str(agy_exe))),
    }
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: backends[kind])

    kinds = ("claude-code", "codex", "agy", "vibe")
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", kinds[0]])
    for kind in kinds:
        monkeypatch.setattr(sys, "argv", ["cli.py", "mcp", "register", "--client", kind])
        cli.main()

    rows = mcp_auth.list_clients(db)
    assert {row["name"] for row in rows if row["revoked_at"] is None} == set(kinds)
    assert len(runner.argvs) == 8  # remove + add for each of the four clients
    tokens: list[str] = []
    for argv in runner.argvs:
        assert "agi-maestro" in argv
        for item in argv:
            # Vibe passes its env as one token (`--env=KEY=VALUE`), the other CLIs as a separate value.
            if item.startswith(f"--env={mcp_auth.ENV_TOKEN}="):
                item = item[len("--env="):]
            if item.startswith(f"{mcp_auth.ENV_TOKEN}="):
                tokens.append(item.split("=", 1)[1])
    assert len(tokens) == 4 and len(set(tokens)) == 4
    for token in tokens:
        assert mcp_auth.authenticate(db, token) is not None


def test_reregistering_one_kind_rotates_only_that_kind(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "claude-code"])
    cli.main()
    monkeypatch.setattr(sys, "argv", ["cli.py", "mcp", "register", "--client", "codex"])
    cli.main()
    monkeypatch.setattr(sys, "argv", ["cli.py", "mcp", "register", "--client", "codex"])
    cli.main()

    tokens = [
        item.split("=", 1)[1]
        for argv in runner.argvs
        for item in argv
        if item.startswith(f"{mcp_auth.ENV_TOKEN}=")
    ]
    claude_token, codex_old, codex_new = tokens
    assert mcp_auth.authenticate(db, claude_token) is not None
    assert mcp_auth.authenticate(db, codex_old) is None
    assert mcp_auth.authenticate(db, codex_new) is not None


def test_mcp_revoke_without_remove_config_keeps_config_and_prints_hint(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "codex"], tty=False)
    _, token = mcp_auth.issue_token(db, name="codex", kind="codex")

    cli.main()

    assert mcp_auth.authenticate(db, token) is None
    assert runner.calls == []
    out = capsys.readouterr().out
    assert "--remove-config" in out


def test_mcp_revoke_codex_with_remove_config_runs_remove_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "codex", "--remove-config"], tty=False)
    _, token = mcp_auth.issue_token(db, name="codex", kind="codex")

    cli.main()

    assert mcp_auth.authenticate(db, token) is None
    assert runner.argvs == [["/opt/bin/codex", "mcp", "remove", "agi-maestro"]]


def test_mcp_revoke_remove_config_can_be_retried_after_the_token_is_revoked(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A removal that failed earlier (the client's CLI was missing) must stay retryable once the token is gone.
    runner = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner)
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "codex", "--remove-config"], tty=False)
    mcp_auth.issue_token(db, name="codex", kind="codex")
    mcp_auth.revoke(db, "codex")

    cli.main()

    assert runner.argvs == [["/opt/bin/codex", "mcp", "remove", "agi-maestro"]]


def test_mcp_revoke_reports_a_malformed_antigravity_config_instead_of_crashing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "antigravity", "--remove-config"], tty=False)
    config = tmp_path / "mcp_config.json"
    config.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(cli, "MCP_CONFIG_PATH", config)  # after _cli, which points it at the test's gemini home
    _, token = mcp_auth.issue_token(db, name="antigravity", kind="antigravity")

    cli.main()

    assert mcp_auth.authenticate(db, token) is None
    assert "Could not remove antigravity configuration" in capsys.readouterr().out
    assert config.read_text(encoding="utf-8") == "{not json"


def test_mcp_revoke_antigravity_with_remove_config_removes_only_agi_maestro_key(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["mcp", "revoke", "--client", "antigravity", "--remove-config"], tty=False)
    config = cli.MCP_CONFIG_PATH
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(json.dumps({
        "mcpServers": {
            "other": {"url": "https://example.com/mcp"},
            "agi-maestro": {"command": "python", "args": ["-P", "-m", "agi_maestro", "mcp-serve"]},
        }
    }), encoding="utf-8")
    _, token = mcp_auth.issue_token(db, name="antigravity", kind="antigravity")

    cli.main()

    assert mcp_auth.authenticate(db, token) is None
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["mcpServers"] == {"other": {"url": "https://example.com/mcp"}}


# --- the deprecated alias and the log ------------------------------------------------------------------------------


def test_register_mcp_is_a_deprecated_alias_for_antigravity(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["register-mcp"])

    cli.main()

    out = capsys.readouterr().out
    assert "deprecated" in out
    data = json.loads(cli.MCP_CONFIG_PATH.read_text(encoding="utf-8"))
    assert data["mcpServers"]["agi-maestro"]["env"][mcp_auth.ENV_TOKEN].startswith("agm_")


def test_the_token_never_reaches_the_output_or_the_events_log(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["mcp", "register", "--client", "antigravity"])

    cli.main()

    captured = capsys.readouterr()
    token = json.loads(cli.MCP_CONFIG_PATH.read_text(encoding="utf-8"))["mcpServers"]["agi-maestro"]["env"][
        mcp_auth.ENV_TOKEN]
    assert token not in captured.out and token not in captured.err
    log = paths.events_log(tmp_path)
    assert not log.exists() or token not in log.read_text(encoding="utf-8")
