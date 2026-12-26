"""ADR 0020 §2: the locked actions Auto still asks for, as a table of positives and close negatives.

Every case is a pure call to :func:`agi_maestro.advisor_permissions.locked_reason` with a workspace, a data directory
and a ``config.toml`` this test made: no CLI, no Engine, no network. The negatives sit next to the positives they
could be confused with — ``git push`` against ``git push --force``, ``pip`` inside a virtual environment against the
computer's own Python, a path inside the workspace against one outside it, ``agimaestro status`` against
``agimaestro config set`` — because the rule is a match on a command's text, and a rule that matches too much is as
wrong as one that matches too little.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor_permissions


@pytest.fixture()
def places(tmp_path: Path) -> dict[str, Any]:
    """A workspace, a data directory and a configuration directory, all real folders of this test's own."""
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "sub").mkdir()
    (workspace / ".venv" / "bin").mkdir(parents=True)
    home = tmp_path / "home"
    (home / "database").mkdir(parents=True)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = config_dir / "config.toml"
    config_path.write_text("", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    return {
        "workspace": workspace,
        "home": home,
        "config_dir": config_dir,
        "config_path": config_path,
        "outside": outside,
    }


def _reason(places: dict[str, Any], tool_name: str, tool_input: dict[str, Any]) -> str | None:
    return advisor_permissions.locked_reason(
        tool_name,
        tool_input,
        workspace=[str(places["workspace"])],
        home=places["home"],
        config_path=places["config_path"],
    )


def _command(places: dict[str, Any], command: str) -> str | None:
    return _reason(places, "Bash", {"command": command})


# --- 1. the program's own settings and data (ADR 0020 §2.1) ----------------------------------------------------------

def test_a_write_inside_the_data_directory_is_locked(places: dict[str, Any]) -> None:
    for name in ("database/agi-maestro.db", "gui/password.hash", "engine/token", "config.toml", "events.jsonl"):
        reason = _reason(places, "Write", {"file_path": str(places["home"] / name), "content": "x"})
        assert reason == "writes inside the program's data directory", name


def test_a_write_inside_the_configuration_directory_is_locked(places: dict[str, Any]) -> None:
    reason = _reason(places, "Edit", {"file_path": str(places["config_path"]), "old_string": "a", "new_string": "b"})

    assert reason == "writes the program's own configuration"


def test_a_write_inside_the_workspace_is_not_locked(places: dict[str, Any]) -> None:
    for name in ("a.py", "sub/b.py"):
        assert _reason(places, "Write", {"file_path": str(places["workspace"] / name), "content": "x"}) is None
    assert _reason(places, "MultiEdit", {"file_path": str(places["workspace"] / "a.py"), "edits": []}) is None
    assert _reason(places, "NotebookEdit", {"notebook_path": str(places["workspace"] / "a.ipynb")}) is None


def test_a_write_outside_the_workspace_is_locked(places: dict[str, Any]) -> None:
    reason = _reason(places, "Write", {"file_path": str(places["outside"] / "a.py"), "content": "x"})

    assert reason == "writes outside the workspace folders"


def test_a_write_that_only_reaches_the_data_directory_after_resolution_is_locked(places: dict[str, Any]) -> None:
    sneaky = places["workspace"] / ".." / "home" / "database" / "agi-maestro.db"

    assert _reason(places, "Write", {"file_path": str(sneaky), "content": "x"}) == (
        "writes inside the program's data directory"
    )


@pytest.mark.parametrize(
    "command",
    [
        "agimaestro config set advisor.permission_mode auto",
        "agimaestro schedule add --kind audit",
        "agimaestro project-settings set alpha profile quick",
        "agimaestro apply-policy set",
        "agimaestro advisor set --backend claude",
        "agimaestro engine start",
        "agimaestro gui password",
        "agimaestro mcp register --client claude-code",
        "agimaestro notify test",
        "agimaestro register /repos/alpha",
        "agimaestro init",
        "agimaestro setup",
        "python -m agi_maestro config set x y",
    ],
)
def test_a_command_that_runs_the_programs_own_commands_is_locked(places: dict[str, Any], command: str) -> None:
    reason = _command(places, command)

    assert reason is not None, command
    assert "program's own" in reason


@pytest.mark.parametrize(
    "command",
    [
        "agimaestro status",
        "agimaestro audit now --project alpha",
        "agimaestro jobs list",
        "agimaestro findings list --run RUN-1",
        "agimaestro --help",
    ],
)
def test_a_read_only_agimaestro_command_is_not_locked(places: dict[str, Any], command: str) -> None:
    assert _command(places, command) is None, command


@pytest.mark.parametrize(
    "command",
    [
        "export AGI_MAESTRO_ROLE=worker",
        "set AGI_MAESTRO_HOME=C:\\data",
        "$env:AGI_MAESTRO_ROLE = 'worker'",
        "unset AGI_MAESTRO_HOME",
        "echo $AGI_MAESTRO_ROLE",
    ],
)
def test_a_command_that_touches_the_programs_own_environment_is_locked(
    places: dict[str, Any], command: str
) -> None:
    reason = _command(places, command)

    assert reason is not None, command
    assert "AGI_MAESTRO_" in reason


# --- 2. anything outside the workspace folders (ADR 0020 §2.2) --------------------------------------------------------

@pytest.mark.parametrize("command", ["./script.sh", "echo x > ./notes.txt", "mkdir ./tmp", "../other-turn/run.sh"])
def test_the_advisors_own_scratch_folder_is_not_locked(places: dict[str, Any], command: str) -> None:
    # A relative word lands in the advisor's working directory, `<home>/advisor/turns/<turn_id>`: its own scratch.
    assert _command(places, command) is None, command


def test_climbing_out_of_the_scratch_folder_into_the_data_directory_is_locked(places: dict[str, Any]) -> None:
    reason = _command(places, "echo x > ./../../../config.toml")

    assert reason is not None and "data directory" in reason


@pytest.mark.parametrize(
    "command",
    [
        "cat /etc/passwd",
        "rm -rf ~/projects",
        "cp a.txt /tmp/x",
        "cd /tmp && ls",
        "ls /usr/local/bin",
        "bash -c 'cat /etc/passwd'",
        "sh -c 'rm -rf /var/tmp/x'",
        "powershell -Command 'Get-Content C:\\Windows\\win.ini'",
        "cmd /c 'type C:\\Windows\\win.ini'",
        "../../config.toml",
        "cat ./../../../db/agi-maestro.db",
    ],
)
def test_a_command_that_names_a_path_outside_the_workspace_is_locked(
    places: dict[str, Any], command: str
) -> None:
    reason = _command(places, command)

    assert reason is not None, command
    # A Windows path on a POSIX machine cannot be read there, and an unreadable path is locked too.
    assert any(text in reason for text in ("outside the workspace folders", "data directory", "cannot be read"))


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "git status --short",
        "git diff origin/main",
        "python -m pytest",
        "npm run build",
        "npm run lint -- --fix",
        "curl https://example.com",
        "echo hello",
        "make test",
    ],
)
def test_an_ordinary_command_is_not_locked(places: dict[str, Any], command: str) -> None:
    assert _command(places, command) is None, command


def test_a_command_that_names_a_path_inside_the_workspace_is_not_locked(places: dict[str, Any]) -> None:
    folder = places["workspace"]

    assert _command(places, f"cd {folder} && ls") is None
    assert _command(places, f"cat {folder / 'a.py'}") is None
    assert _command(places, f"python {folder / 'sub' / 'b.py'}") is None


def test_a_command_that_writes_into_the_data_directory_is_locked(places: dict[str, Any]) -> None:
    reason = _command(places, f"echo hi > {places['home'] / 'database' / 'x'}")

    assert reason == "names a path inside the program's data directory"


def test_a_chain_is_decided_one_command_at_a_time(places: dict[str, Any]) -> None:
    assert _command(places, "git status && git push --force") is not None
    assert _command(places, "ls; cat /etc/passwd") is not None
    assert _command(places, "ls | grep x") is None
    assert _command(places, "ls\ncat /etc/passwd") is not None


# --- 3. the computer's own settings and software (ADR 0020 §2.3) ------------------------------------------------------

@pytest.mark.parametrize(
    ("command", "word"),
    [
        ("schtasks /create /tn x /tr y", "scheduled tasks"),
        ("systemctl restart nginx", "services"),
        ("launchctl unload ~/Library/LaunchAgents/x.plist", "services"),
        ("crontab -e", "scheduled tasks"),
        ("reg add HKLM\\Software\\X /v y /d 1", "registry"),
        ("setx PATH C:\\x", "environment variables"),
        ("powershell -Command 'Set-ItemProperty HKLM:\\Software\\X -Name y -Value 1'", "registry"),
        ("winget install Git.Git", "software"),
        ("choco install git", "software"),
        ("scoop install git", "software"),
        ("msiexec /i setup.msi", "software"),
        ("apt install git", "software"),
        ("dnf install git", "software"),
        ("brew install git", "software"),
        ("npm install -g typescript", "software"),
        ("pip install requests", "software"),
        ("python -m pip install requests", "software"),
        ("ufw enable", "firewall"),
        ("netsh advfirewall set allprofiles state off", "firewall"),
        ("net user bob /add", "user accounts"),
        ("useradd bob", "user accounts"),
        ("sc create x binPath=y", "services"),
    ],
)
def test_a_command_that_changes_the_computers_own_settings_is_locked(
    places: dict[str, Any], command: str, word: str
) -> None:
    reason = _command(places, command)

    assert reason is not None, command
    assert word in reason, (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "npm install",
        "npm ci",
        "sc query x",
        "net use",
        "netsh interface show interface",
        "pip --version",
    ],
)
def test_a_close_negative_of_the_computers_own_settings_is_not_locked(
    places: dict[str, Any], command: str
) -> None:
    assert _command(places, command) is None, command


def test_pip_inside_a_virtual_environment_is_not_a_global_install(places: dict[str, Any]) -> None:
    """The ADR's own example: `pip install` inside `.venv` is the workspace's business, not the computer's."""
    venv_pip = places["workspace"] / ".venv" / "bin" / "pip"

    assert _command(places, f"{venv_pip} install requests") is None
    assert _command(places, "pip install requests") == "installs software for the whole computer"


# --- 4. git history that cannot be recovered (ADR 0020 §2.4) ----------------------------------------------------------

@pytest.mark.parametrize(
    "command",
    [
        "git push --force",
        "git push -f origin main",
        "git push --force-with-lease",
        "git push --force-if-includes",
        "git push --delete origin old",
        "git push origin :old-branch",
        "git branch -D main",
        "git branch --delete --force main",
        "git reset --hard HEAD~1",
        "git filter-branch --all",
        "git filter-repo --path src",
        "git reflog expire --all",
        "git gc --prune=now",
        "git gc --prune now",
        "git tag -d v1 && git push origin v1",
    ],
)
def test_a_command_that_rewrites_git_history_is_locked(places: dict[str, Any], command: str) -> None:
    assert _command(places, command) is not None, command


@pytest.mark.parametrize(
    "command",
    [
        "git push",
        "git push origin main",
        "git push --tags",
        "git branch -d merged",
        "git branch feature",
        "git reset --soft HEAD~1",
        "git reset HEAD a.py",
        "git gc",
        "git reflog",
        "git tag -d v1",
        "git tag v1",
        "git log --oneline -5",
    ],
)
def test_a_close_negative_of_git_history_is_not_locked(places: dict[str, Any], command: str) -> None:
    assert _command(places, command) is None, command


# --- the shape of the answer ------------------------------------------------------------------------------------------

def test_a_tool_that_is_neither_a_write_nor_a_command_is_not_locked(places: dict[str, Any]) -> None:
    for name, tool_input in (
        ("Read", {"file_path": "/etc/passwd"}),
        ("Glob", {"pattern": "**/*.py"}),
        ("Grep", {"pattern": "secret"}),
        ("WebFetch", {"url": "https://example.com"}),
        ("mcp__agi-maestro__agimaestro_get_status", {}),
    ):
        assert _reason(places, name, tool_input) is None, name


def test_a_write_with_no_path_is_locked_and_an_empty_command_is_not(places: dict[str, Any]) -> None:
    """A request the rule cannot decide is locked, never allowed (ADR 0020 §2.2).

    A write that names no path cannot be shown to be inside the workspace, so it raises a card. A command tool with
    no command asks for nothing, so there is nothing to decide.
    """
    assert _reason(places, "Write", {}) == "writes a file whose path the request does not name"
    assert _reason(places, "Edit", {"old_string": "a", "new_string": "b"}) == (
        "writes a file whose path the request does not name"
    )
    assert _reason(places, "Bash", {}) is None
    assert _reason(places, "Bash", {"command": "   "}) is None


def test_a_command_whose_working_directory_is_outside_the_workspace_is_locked(places: dict[str, Any]) -> None:
    """ADR 0020 §2.2: the working directory a command names is a path like any other."""
    for key in ("cwd", "workdir", "working_directory"):
        assert _reason(places, "Bash", {"command": "ls", key: str(places["outside"])}) == (
            "runs in a folder outside the workspace folders"
        ), key
        assert _reason(places, "Bash", {"command": "ls", key: str(places["home"])}) == (
            "runs in a folder inside the program's data directory"
        ), key
        assert _reason(places, "Bash", {"command": "ls", key: str(places["workspace"])}) is None, key


def test_the_platforms_own_paths_are_read_when_the_caller_names_none() -> None:
    """Without a workspace, home or config path the program's own defaults are read, and nothing is inside them."""
    assert advisor_permissions.locked_reason("Bash", {"command": "ls -la"}) is None
    assert advisor_permissions.locked_reason("Bash", {"command": "git push --force"}) is not None


def test_a_command_tool_other_than_bash_is_decided_the_same_way(places: dict[str, Any]) -> None:
    for name in ("PowerShell", "Shell", "Terminal"):
        assert _reason(places, name, {"command": "git push --force"}) is not None, name
        assert _reason(places, name, {"command": "ls -la"}) is None, name


# --- the ways a command line hides what it runs (ADR 0020 §2) ---------------------------------------------------------
#
# The rule matches a command's text, so every spelling that reaches the same program has to be read the same way. Each
# case below is one of those spellings: a redirection, an environment reference, a prefix, a substitution, a wrapper's
# combined flag, a Windows extension, a Python spelling, or a git/pip/npm flag. The negatives sit beside them, because
# a rule that matches too much is as wrong as one that matches too little.

def _encoded(command: str) -> str:
    """One command as PowerShell's `-EncodedCommand` carries it: base64 of UTF-16LE text."""
    import base64

    return base64.b64encode(command.encode("utf-16-le")).decode("ascii")


@pytest.mark.parametrize(
    "command",
    [
        # A redirection operator in front of the path is not part of the word.
        "echo x >C:\\Users\\owner\\.agi-maestro\\config.toml",
        "cat >>~/.agi-maestro/gui/password.hash",
        "cmd 2>C:\\Users\\owner\\.agi-maestro\\engine\\token",
        "echo x &>C:\\Users\\owner\\.agi-maestro\\config.toml",
        # A home or application-data environment reference names a folder the rule cannot resolve.
        "cat $HOME/.agi-maestro/config.toml",
        "cat ${HOME}/.agi-maestro/config.toml",
        "type %APPDATA%\\agi-maestro\\config.toml",
        "type %USERPROFILE%\\agi-maestro\\config.toml",
        "powershell -Command \"Get-Content $env:USERPROFILE\\.agi-maestro\\config.toml\"",
        # A path that walks up with `..` in the middle says where it lands.
        "cat a/../../../../config.toml",
        "cat sub\\..\\..\\..\\config.toml",
        # A leading assignment or a transparent wrapper does not change the command it runs.
        "FOO=1 agimaestro config set advisor.permission_mode auto",
        "FOO=1 git push --force",
        "env agimaestro config set advisor.permission_mode auto",
        "env -i FOO=1 git push --force",
        "sudo git push --force",
        "sudo -u root git push --force",
        "command git push --force",
        "exec git push --force",
        "nohup git push --force",
        "timeout 5 git push --force",
        "timeout -s KILL 5 git push --force",
        # A command substitution and a subshell run a command of their own.
        "echo $(git push --force)",
        "echo `agimaestro config set advisor.permission_mode auto`",
        "(git push --force)",
        "x=$(git push --force)",
        # A wrapper's combined flag still carries the command.
        "bash -lc \"git push --force\"",
        "sh -ec \"agimaestro config set advisor.permission_mode auto\"",
        "zsh -ic \"git push --force\"",
        # A PowerShell encoded command is decoded and decided as a command of its own.
        "powershell -EncodedCommand " + _encoded("git push --force"),
        "pwsh -enc " + _encoded("agimaestro config set advisor.permission_mode auto"),
        "powershell -e " + _encoded("git push --force"),
        # A Windows extension does not hide the program.
        "npm.cmd install -g evil",
        "scoop.cmd install foo",
        "agimaestro.bat config set advisor.permission_mode auto",
        "agimaestro.ps1 config set advisor.permission_mode auto",
        # Every spelling of the program's own Python module.
        "python3.12 -m agi_maestro config set advisor.permission_mode auto",
        "python -m agi_maestro.cli config set advisor.permission_mode auto",
        "python -magi_maestro config set advisor.permission_mode auto",
        "python3 -m agi_maestro advisor set --backend claude",
        # Git history that cannot be recovered, however git spells the force.
        "git push --force-with-lease=main:abc",
        "git push origin +main",
        "git push -uf origin main",
        "git branch -Df foo",
        "git branch -df foo",
        "git branch -d -f foo",
        # A global install, however pip and npm spell it.
        "pip install virtual_env",
        "pip install /workspace/venv/pkg",
        "pip --proxy http://x install evil",
        "npm --prefix /workspace -g install evil",
    ],
)
def test_a_command_that_hides_what_it_runs_is_locked(places: dict[str, Any], command: str) -> None:
    reason = _command(places, command)

    assert reason is not None, command


@pytest.mark.parametrize(
    "command",
    [
        # The same spellings, doing ordinary work: none of them is a card.
        "git push",
        "git push origin main",
        "git push -u origin main",
        "git push --tags",
        "git branch -d merged",
        "git branch -a",
        "git branch feature",
        "git reset --soft HEAD~1",
        "git gc",
        "git reflog",
        "git tag -d v1",
        "git log --oneline -5",
        "pip --version",
        "pip list",
        "npm install",
        "npm ci",
        "npm run build",
        "python -m pytest",
        "python3.12 -m pytest -q",
        "python -m pip --version",
        "echo hello",
        "echo $(date)",
        "echo `date`",
        "ls -la",
        "make test",
        "curl https://example.com",
        "bash -c 'ls -la'",
        "bash -lc 'npm run build'",
        "powershell -Command 'Get-ChildItem'",
        "env FOO=1 ls",
        "timeout 5 npm run build",
        "sudo -n ls",
        "sc query x",
        "net use",
        "netsh interface show interface",
    ],
)
def test_a_close_negative_of_the_hidden_spellings_is_not_locked(places: dict[str, Any], command: str) -> None:
    assert _command(places, command) is None, command


def test_a_redirection_into_the_workspace_is_not_locked(places: dict[str, Any]) -> None:
    """The ADR's own example: `echo x > ./out.txt` inside the workspace is the workspace's business."""
    folder = places["workspace"]

    assert _command(places, f"echo x > {folder / 'out.txt'}") is None
    assert _command(places, f"echo x >>{folder / 'out.txt'}") is None
    assert _command(places, f"cat <{folder / 'in.txt'}") is None
    assert _command(places, f"echo x > {places['outside'] / 'out.txt'}") is not None


def test_pip_inside_a_virtual_environment_is_not_a_global_install_by_its_arguments(places: dict[str, Any]) -> None:
    """Only the executable decides: a venv name in the arguments never makes the install local."""
    venv_pip = places["workspace"] / ".venv" / "bin" / "pip"

    assert _command(places, f"{venv_pip} install requests") is None
    assert _command(places, f"VIRTUAL_ENV={places['workspace'] / '.venv'} pip install requests") is None
    assert _command(places, "pip install virtual_env") == "installs software for the whole computer"
    assert _command(places, "pip install /workspace/venv/pkg") == "installs software for the whole computer"


def test_a_powershell_encoded_command_that_cannot_be_read_is_locked(places: dict[str, Any]) -> None:
    """An unreadable payload is locked, never let through: the rule never guesses what a command does."""
    assert _command(places, "powershell -EncodedCommand !!!not-base64!!!") == (
        "runs a PowerShell command the rule cannot read"
    )
    assert _command(places, "powershell -EncodedCommand " + _encoded("Get-ChildItem")) is None
