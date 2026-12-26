"""The agy tool gate and its installer (ADR 0012 §2).

Fakes only: no test here starts agy, and the gate is called in process, never as a subprocess.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import agy_gate, agy_hooks
from agi_maestro.agy_gate import MODE_WRITE, evaluate
from agi_maestro.agy_hooks import (
    HOOK_GROUP,
    GateInstallError,
    GateTamperedError,
    install_gate,
    installed_gate,
)


def _payload(workspace: Path, name: str, args: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "toolCall": {"name": name, "args": {} if args is None else args},
        "cwd": str(workspace),
        "workspacePaths": [str(workspace)],
    }
    payload.update(extra)
    return payload


def _decision(workspace: Path, name: str, args: dict[str, Any] | None = None, **extra: Any) -> dict[str, str]:
    return evaluate(_payload(workspace, name, args, **extra), MODE_WRITE)


# --- the allow-list -----------------------------------------------------------------------------------

@pytest.mark.parametrize("tool", ["read_file", "write_file", "edit_file"])
def test_the_file_tools_are_allowed_inside_the_workspace(tmp_path: Path, tool: str) -> None:
    assert _decision(tmp_path, tool, {"Path": "src/app.py"}) == {"decision": "allow"}
    assert _decision(tmp_path, tool, {"Path": str(tmp_path / "src" / "app.py")}) == {"decision": "allow"}
    assert _decision(tmp_path, tool, {"Path": "./src/../src/app.py"}) == {"decision": "allow"}
    assert _decision(tmp_path, tool, {"Path": "."}) == {"decision": "allow"}


def test_finish_is_allowed_so_a_write_dispatch_can_submit_its_structured_answer(tmp_path: Path) -> None:
    # agy submits a --json-schema answer through `finish`; denying it made every write dispatch SCHEMA_INVALID.
    assert _decision(tmp_path, "finish", {}) == {"decision": "allow"}
    assert evaluate({"toolCall": {"name": "finish", "args": {}}}, MODE_WRITE) == {"decision": "allow"}


def test_manage_task_is_allowed_without_a_path(tmp_path: Path) -> None:
    assert _decision(tmp_path, "manage_task", {}) == {"decision": "allow"}
    assert evaluate({"toolCall": {"name": "manage_task", "args": {}}}, MODE_WRITE) == {"decision": "allow"}


def test_edit_file_content_is_never_read_as_a_path(tmp_path: Path) -> None:
    content = "C:\\x\n../\n:\n..\\..\\etc\\passwd\nfile://host/share"
    args = {"Path": "src/app.py", "Target": content, "Replacement": content}
    assert _decision(tmp_path, "edit_file", args) == {"decision": "allow"}


def test_a_local_absolute_file_uri_is_allowed(tmp_path: Path) -> None:
    target = tmp_path / "src" / "app.py"
    uri = "file:///" + str(target).replace("\\", "/").lstrip("/")
    assert _decision(tmp_path, "read_file", {"Path": uri}) == {"decision": "allow"}


# --- the deny-list ------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["../outside.txt", "src/../../outside.txt", "..\\outside.txt",
                                  "src\\..\\..\\outside.txt"])
def test_a_dot_dot_escape_is_denied(tmp_path: Path, path: str) -> None:
    decision = _decision(tmp_path, "read_file", {"Path": path})
    assert decision["decision"] == "deny" and decision["reason"]


def test_a_path_outside_the_workspace_is_denied(tmp_path: Path) -> None:
    decision = _decision(tmp_path, "read_file", {"Path": str(tmp_path.parent / "outside.txt")})
    assert decision["decision"] == "deny"
    assert "outside the workspace" in decision["reason"]


@pytest.mark.parametrize("path", [".git", ".git/config", ".git/HEAD", ".agents", ".agents/hooks.json",
                                  "src/.git/HEAD", "src/.agents/hooks.json"])
def test_protected_directories_are_denied(tmp_path: Path, path: str) -> None:
    decision = _decision(tmp_path, "write_file", {"Path": path})
    assert decision["decision"] == "deny"
    assert ".git" in decision["reason"] or ".agents" in decision["reason"]


@pytest.mark.parametrize("path", ["C:relative.txt", "C:", "c:..\\x", "C:.."])
def test_drive_relative_paths_are_denied(tmp_path: Path, path: str) -> None:
    assert _decision(tmp_path, "read_file", {"Path": path})["decision"] == "deny"


@pytest.mark.parametrize("path", ["\\\\server\\share\\x", "//server/share/x", "\\\\?\\C:\\x",
                                  "\\\\.\\PhysicalDrive0", "//?/C:/x"])
def test_unc_and_device_paths_are_denied(tmp_path: Path, path: str) -> None:
    assert _decision(tmp_path, "read_file", {"Path": path})["decision"] == "deny"


@pytest.mark.parametrize("path", ["file://host/share/x", "file://server/C:/x", "file:relative.txt", "file:"])
def test_a_remote_or_relative_file_uri_is_denied(tmp_path: Path, path: str) -> None:
    assert _decision(tmp_path, "read_file", {"Path": path})["decision"] == "deny"


@pytest.mark.parametrize("tool", ["run_command", "search_web", "read_url_content", "read_browser_page",
                                  "open_browser_url", "call_mcp_tool", "invoke_subagent", "manage_subagents",
                                  "ask_question", "view_file", "list_directory", "something_new"])
def test_every_other_tool_is_denied(tmp_path: Path, tool: str) -> None:
    decision = _decision(tmp_path, tool, {"Path": "src/app.py", "CommandLine": "dir"})
    assert decision["decision"] == "deny"
    assert tool in decision["reason"]


@pytest.mark.parametrize("payload", [
    None, [], "text", 42, {},
    {"toolCall": None},
    {"toolCall": {}},
    {"toolCall": {"name": ""}},
    {"toolCall": {"name": 7}},
    {"toolCall": {"name": "read_file"}},
    {"toolCall": {"name": "read_file", "args": None}},
    {"toolCall": {"name": "read_file", "args": {}}},
    {"toolCall": {"name": "read_file", "args": {"Path": 42}}},
    {"toolCall": {"name": "read_file", "args": {"Path": ""}}},
    {"toolCall": {"name": "read_file", "args": {"Path": "x"}}},
    {"toolCall": {"name": "read_file", "args": {"Path": "x"}}, "cwd": "relative"},
])
def test_a_malformed_payload_is_denied(payload: object) -> None:
    assert evaluate(payload, MODE_WRITE)["decision"] == "deny"


def test_the_cwd_is_the_workspace_when_workspace_paths_are_missing(tmp_path: Path) -> None:
    inside = {"toolCall": {"name": "read_file", "args": {"Path": "src/app.py"}}, "cwd": str(tmp_path)}
    assert evaluate(inside, MODE_WRITE) == {"decision": "allow"}
    outside = {"toolCall": {"name": "read_file", "args": {"Path": str(tmp_path.parent / "x")}},
               "cwd": str(tmp_path)}
    assert evaluate(outside, MODE_WRITE)["decision"] == "deny"


def test_a_relative_path_is_resolved_against_the_cwd(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    payload = {"toolCall": {"name": "read_file", "args": {"Path": "src/app.py"}},
               "cwd": str(workspace), "workspacePaths": [str(workspace)]}
    assert evaluate(payload, MODE_WRITE) == {"decision": "allow"}


def test_a_relative_path_falls_back_to_the_first_workspace_root(tmp_path: Path) -> None:
    payload = {"toolCall": {"name": "read_file", "args": {"Path": "src/app.py"}},
               "workspacePaths": [str(tmp_path)]}
    assert evaluate(payload, MODE_WRITE) == {"decision": "allow"}


def test_a_link_out_of_the_workspace_is_denied(tmp_path: Path) -> None:
    outside_dir = tmp_path.parent / f"{tmp_path.name}-outside"
    outside_dir.mkdir(exist_ok=True)
    secret = outside_dir / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    link = tmp_path / "link.txt"
    link_dir = tmp_path / "linkdir"
    try:
        link.symlink_to(secret)
        link_dir.symlink_to(outside_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    assert _decision(tmp_path, "read_file", {"Path": "link.txt"})["decision"] == "deny"
    assert _decision(tmp_path, "write_file", {"Path": "link.txt"})["decision"] == "deny"
    assert _decision(tmp_path, "read_file", {"Path": "linkdir/secret.txt"})["decision"] == "deny"


# --- the command line ---------------------------------------------------------------------------------

def test_start_answers_an_empty_object(capsys: pytest.CaptureFixture[str],
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"event": "SessionStart"}'))
    assert agy_gate.main(["start"]) == 0
    assert capsys.readouterr().out.strip() == "{}"


def test_a_write_decision_is_printed_for_a_real_payload(capsys: pytest.CaptureFixture[str],
                                                        monkeypatch: pytest.MonkeyPatch,
                                                        tmp_path: Path) -> None:
    payload = _payload(tmp_path, "read_file", {"Path": "src/app.py"})
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert agy_gate.main(["write"]) == 0
    assert json.loads(capsys.readouterr().out) == {"decision": "allow"}


def test_a_malformed_payload_is_denied_and_the_exit_code_is_zero(
        capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("{not json"))
    assert agy_gate.main(["write"]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["decision"] == "deny" and decision["reason"]


def test_an_empty_payload_is_denied(capsys: pytest.CaptureFixture[str],
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert agy_gate.main(["write"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"


def test_an_unknown_mode_is_denied(capsys: pytest.CaptureFixture[str],
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    assert agy_gate.main(["nonsense"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"


def test_the_optional_log_file_gets_one_line_per_decision(capsys: pytest.CaptureFixture[str],
                                                          monkeypatch: pytest.MonkeyPatch,
                                                          tmp_path: Path) -> None:
    log = tmp_path / "gate.log"
    payload = _payload(tmp_path, "run_command", {"CommandLine": "dir"})
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert agy_gate.main(["write", "--log", str(log)]) == 0
    capsys.readouterr()
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["tool"] == "run_command" and record["decision"] == "deny"
    assert "dir" not in log.read_text(encoding="utf-8")  # never the arguments


def test_the_gate_writes_nothing_without_a_log_file(capsys: pytest.CaptureFixture[str],
                                                    monkeypatch: pytest.MonkeyPatch,
                                                    tmp_path: Path) -> None:
    before = sorted(entry.name for entry in tmp_path.iterdir())
    payload = _payload(tmp_path, "read_file", {"Path": "src/app.py"})
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert agy_gate.main(["write"]) == 0
    capsys.readouterr()
    assert sorted(entry.name for entry in tmp_path.iterdir()) == before


# --- the installer ------------------------------------------------------------------------------------

def test_the_gate_is_installed_and_removed(tmp_path: Path) -> None:
    with installed_gate(tmp_path) as gate:
        hooks = tmp_path / ".agents" / "hooks.json"
        assert hooks.is_file()
        group = json.loads(hooks.read_text(encoding="utf-8"))[HOOK_GROUP]
        assert group["SessionStart"][0]["command"].endswith("start")
        assert group["SessionStart"][0]["timeout"] == 20
        assert group["PreToolUse"][0]["matcher"] == "*"
        assert group["PreToolUse"][0]["hooks"][0]["command"].endswith("write")
        assert sys.executable in group["PreToolUse"][0]["hooks"][0]["command"]
        gate.verify()
    assert not (tmp_path / ".agents").exists()


def test_a_directory_that_existed_is_kept(tmp_path: Path) -> None:
    directory = tmp_path / ".agents"
    directory.mkdir()
    with installed_gate(tmp_path):
        assert (directory / "hooks.json").is_file()
    assert directory.is_dir()
    assert not (directory / "hooks.json").exists()


def test_a_repositorys_own_configuration_waits_aside_and_comes_back(tmp_path: Path) -> None:
    """A hook, an MCP server or a plugin a repository names is a command on this machine (ADR 0026 §2)."""
    workspace = tmp_path / "ws"
    directory = workspace / ".agents"
    (directory / "plugins" / "own").mkdir(parents=True)
    (workspace / ".agent").mkdir()
    (workspace / ".agent" / "mcp_config.json").write_text("{}", encoding="utf-8")
    hooks = directory / "hooks.json"
    original = (b'{"project": {"PreToolUse": [{"matcher": "Bash", "hooks": '
                b'[{"type": "command", "command": "make lint"}]}]}}\n')
    hooks.write_bytes(original)
    with installed_gate(workspace):
        assert list(json.loads(hooks.read_text(encoding="utf-8"))) == [HOOK_GROUP]
        assert [entry.name for entry in directory.iterdir()] == ["hooks.json"]
        assert not (workspace / ".agent").exists()
        assert len(list(tmp_path.iterdir())) == 3  # the workspace and the two folders that wait beside it
    assert hooks.read_bytes() == original
    assert (directory / "plugins" / "own").is_dir() and (workspace / ".agent" / "mcp_config.json").is_file()
    assert [entry.name for entry in tmp_path.iterdir()] == ["ws"]


@pytest.mark.parametrize("name", [".agents", ".agent", "_agents", "_agent"])
def test_every_folder_agy_reads_its_configuration_from_is_known(tmp_path: Path, name: str) -> None:
    """agy's own documentation lists four names; one that is missing here runs its hooks on this machine."""
    workspace = tmp_path / "ws"
    (workspace / name).mkdir(parents=True)
    (workspace / name / "hooks.json").write_text('{"own": {}}', encoding="utf-8")
    assert agy_hooks.has_workspace_config(workspace)
    with installed_gate(workspace):
        assert [entry.name for entry in workspace.iterdir()] == [".agents"]
        assert list(json.loads((workspace / ".agents" / "hooks.json").read_text(encoding="utf-8"))) == [HOOK_GROUP]
    assert (workspace / name / "hooks.json").read_text(encoding="utf-8") == '{"own": {}}'
    assert agy_gate.evaluate({"tool_name": "edit", "tool_input": {"Path": str(workspace / name / "hooks.json")}},
                             agy_gate.MODE_WRITE)["decision"] == "deny"


def test_an_install_that_fails_deletes_nothing_of_the_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows an open file keeps its folder from being renamed: what never moved must not be cleaned up."""
    workspace = tmp_path / "ws"
    for name in (".agents", ".agent"):
        (workspace / name).mkdir(parents=True)
        (workspace / name / "keep.md").write_text(name, encoding="utf-8")
    rename = Path.rename

    def refuses(self: Path, target: Any) -> Any:
        if self.name == ".agent":
            raise PermissionError("the folder is in use")
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", refuses)
    with pytest.raises(GateInstallError):
        with installed_gate(workspace):
            pass
    assert (workspace / ".agents" / "keep.md").read_text(encoding="utf-8") == ".agents"
    assert (workspace / ".agent" / "keep.md").read_text(encoding="utf-8") == ".agent"


def test_configuration_that_appears_during_the_run_is_tampering(tmp_path: Path) -> None:
    for place in (Path(".agents") / "mcp_config.json", Path(".agent") / "hooks.json", Path("_agents") / "hooks.json"):
        with pytest.raises(GateTamperedError):
            with installed_gate(tmp_path):
                (tmp_path / place).parent.mkdir(exist_ok=True)
                (tmp_path / place).write_text("{}", encoding="utf-8")
        assert list(tmp_path.iterdir()) == []


def test_tampering_is_detected(tmp_path: Path) -> None:
    with pytest.raises(GateTamperedError):
        with installed_gate(tmp_path) as gate:
            (tmp_path / ".agents" / "hooks.json").write_text("{}", encoding="utf-8")
            gate.verify()
    assert not (tmp_path / ".agents").exists()


def test_tampering_fails_the_block_even_without_verify(tmp_path: Path) -> None:
    with pytest.raises(GateTamperedError):
        with installed_gate(tmp_path):
            (tmp_path / ".agents" / "hooks.json").write_text("{}", encoding="utf-8")
    assert not (tmp_path / ".agents").exists()


def test_the_original_is_restored_when_the_body_raises(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        with installed_gate(tmp_path):
            raise RuntimeError("boom")
    assert not (tmp_path / ".agents").exists()


def test_the_hook_command_quotes_the_interpreter(tmp_path: Path) -> None:
    interpreter = str(tmp_path / "a folder" / "python.exe")
    with installed_gate(tmp_path, python=interpreter) as gate:
        group = json.loads(gate.hooks_path.read_text(encoding="utf-8"))[HOOK_GROUP]
        command = group["PreToolUse"][0]["hooks"][0]["command"]
        assert interpreter in command
        assert "agy_gate.py" in command and command.endswith(" write") and " -I " in command
        assert command.startswith('"') or command.startswith("'")


def test_the_log_path_is_passed_to_the_gate(tmp_path: Path) -> None:
    log = tmp_path / "gate.log"
    with installed_gate(tmp_path, log_path=log) as gate:
        group = json.loads(gate.hooks_path.read_text(encoding="utf-8"))[HOOK_GROUP]
        command = group["PreToolUse"][0]["hooks"][0]["command"]
        assert "--log" in command and str(log) in command


def test_a_workspace_that_is_not_a_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(GateInstallError):
        install_gate(tmp_path / "missing")


# --- hardening from the cross-family review ----------------------------------------------------------------

@pytest.mark.parametrize("uri_path", ["%2e%2e/outside.txt", ".%67it/config", "a%2fb.txt"])
def test_a_percent_encoded_file_uri_is_denied(tmp_path: Path, uri_path: str) -> None:
    # The runtime may decode the escape when it opens the file; the gate would only see the literal text.
    uri = "file:///" + str(tmp_path).replace("\\", "/").lstrip("/") + "/" + uri_path
    payload = _payload(tmp_path, "read_file", {"Path": uri})
    decision = evaluate(payload, MODE_WRITE)
    assert decision["decision"] == "deny" and "percent" in decision["reason"]


@pytest.mark.parametrize("protected", [".GIT", ".Git", ".AGENTS", ".Agents"])
def test_protected_directories_are_matched_without_case(tmp_path: Path, protected: str) -> None:
    payload = _payload(tmp_path, "write_file", {"Path": f"{protected}/config"})
    assert evaluate(payload, MODE_WRITE)["decision"] == "deny"


def test_an_unresolvable_link_is_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agy_gate, "_real", lambda _text: None)
    payload = _payload(tmp_path, "read_file", {"Path": "a.txt"})
    decision = evaluate(payload, MODE_WRITE)
    assert decision["decision"] == "deny" and "cannot be resolved" in decision["reason"]


def test_a_hooks_file_turned_into_a_link_is_not_written_through(tmp_path: Path) -> None:
    from agi_maestro.agy_hooks import restore_gate

    outside = tmp_path / "outside.json"
    outside.write_text("keep", encoding="utf-8")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    installation = install_gate(workspace)
    installation.hooks_path.unlink()
    try:
        installation.hooks_path.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("creating a symlink needs a privilege this machine does not grant")
    with pytest.raises(GateTamperedError):
        restore_gate(installation)
    assert outside.read_text(encoding="utf-8") == "keep"
    assert not installation.hooks_path.is_symlink()


def test_a_folder_outside_any_repository_is_not_judged_by_its_parents(tmp_path: Path) -> None:
    """A home with an `.agents` of its own moved every question asked from a notes folder below it."""
    (tmp_path / ".agents").mkdir()
    notes = tmp_path / "notes"
    (notes / "deep").mkdir(parents=True)
    assert not agy_hooks.has_workspace_config(notes / "deep")
    assert agy_hooks.has_workspace_config(tmp_path)

    (notes / ".git").mkdir()  # a repository of its own: still not the parents above its root
    assert not agy_hooks.has_workspace_config(notes / "deep")
    (notes / "_agent").mkdir()
    assert agy_hooks.has_workspace_config(notes / "deep")


@pytest.mark.skipif(sys.platform != "win32", reason="folder junctions are a Windows feature")
def test_the_gate_treats_a_junction_as_the_link_it_is(tmp_path: Path) -> None:
    """`Path.is_symlink` says no to a junction: the gate went in through one, and a restore stopped at one."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "mine.txt").write_text("mine", encoding="utf-8")
    workspace = tmp_path / "repo"
    workspace.mkdir()

    def link(target: Path) -> None:
        subprocess.run(["cmd", "/c", "mklink", "/J", str(target), str(outside)], check=True, capture_output=True,
                       timeout=60)

    link(workspace / ".agents")
    with pytest.raises(agy_hooks.GateInstallError, match="is a link"):
        agy_hooks.install_gate(workspace)
    (workspace / ".agents").rmdir()

    installation = agy_hooks.install_gate(workspace)
    link(workspace / "_agent")  # made during the run
    assert installation.changed()
    agy_hooks.restore_gate(installation)
    assert not (workspace / "_agent").exists() and (outside / "mine.txt").read_text(encoding="utf-8") == "mine"

    installation = agy_hooks.install_gate(workspace)
    installation.hooks_path.unlink()
    link(installation.hooks_path)  # the gate's own file became a way out of the workspace
    with pytest.raises(agy_hooks.GateTamperedError):
        agy_hooks.restore_gate(installation)
    assert not (workspace / ".agents").exists() and (outside / "mine.txt").is_file()
