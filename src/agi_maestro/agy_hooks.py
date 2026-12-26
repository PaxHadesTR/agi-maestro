"""Install the agy tool gate into a workspace for one write dispatch (ADR 0012 §2, ADR 0026 §2).

agy reads its hooks, its MCP servers and its plugins from ``<workspace>/.agents`` (and the older ``.agent``). A write
dispatch sets those directories aside, puts one of its own there that holds nothing but the gate's hook group, runs
agy, and puts the workspace back exactly as it was. Two reasons:

- **The repository's own configuration never runs.** A hook, an MCP server or a plugin a repository names is a command
  on the user's machine. agy asks before it trusts a folder in its own interface, but not in ``-p`` mode.
- **The gate that confined the agent is the gate that ran.** Anything that changes in ``.agents`` during the run is
  tampering, and the dispatch fails. agy lets a tool call through when its hook cannot run (since 1.5.25: a missing
  interpreter, a timeout), so :meth:`GateInstallation.verify_calls` compares the calls agy reports with the ones the
  gate allowed: a call the gate never judged fails the dispatch too.
"""

from __future__ import annotations

import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from agi_maestro import agy_gate, osplatform, paths
from agi_maestro.agy_gate import MODE_START, MODE_WRITE

HOOK_GROUP = "agimaestro-gate"
HOOKS_DIRECTORY = ".agents"
HOOKS_FILENAME = "hooks.json"
# Where agy looks for a workspace's own hooks, MCP servers, plugins, rules and skills: the four names its own
# documentation lists ("Workspace Customizations", read in 1.6.4).
WORKSPACE_CONFIG_DIRECTORIES: tuple[str, ...] = (HOOKS_DIRECTORY, ".agent", "_agents", "_agent")
HOOK_TIMEOUT_SECONDS = 20
GATE_FILE = paths.bundled("agy_gate.py")
# The tools that read or write nothing outside agy itself: a call of one that the gate did not see changes nothing.
UNJUDGED_TOOLS = agy_gate.ALWAYS_ALLOWED_TOOLS


class GateError(RuntimeError):
    """The gate could not be installed, verified or restored: the dispatch must fail."""


class GateInstallError(GateError):
    """The hooks file could not be written or restored."""


class GateTamperedError(GateError):
    """The hooks file changed while the agent ran."""


class GateBypassedError(GateError):
    """The agent used a tool the gate did not allow: agy ran it without asking the gate."""


def _is_link(path: Path) -> bool:
    """Whether a path leads somewhere else: a symlink, or a Windows folder junction, which `is_symlink` does not see."""
    return path.is_symlink() or osplatform.is_junction(path)


@dataclass
class GateInstallation:
    """One installed gate: what waits aside, and whether anything changed while the agent ran."""

    hooks_path: Path
    installed: bytes
    log_path: Path | None = None
    # The workspace's own configuration directories, and where each of them waits until the run is over.
    set_aside: list[tuple[Path, Path]] = field(default_factory=list)
    tampered: bool = False

    @property
    def workspace(self) -> Path:
        return self.hooks_path.parent.parent

    def changed(self) -> bool:
        """Whether the configuration agy read is still exactly what the gate installed."""
        directory = self.hooks_path.parent
        try:
            if _is_link(directory) or _is_link(self.hooks_path):
                return True
            if sorted(entry.name for entry in directory.iterdir()) != [HOOKS_FILENAME]:
                return True
            if self.hooks_path.read_bytes() != self.installed:
                return True
        except OSError:
            return True
        return any(os.path.lexists(self.workspace / name) for name in WORKSPACE_CONFIG_DIRECTORIES
                   if name != HOOKS_DIRECTORY)

    def verify(self) -> None:
        """Raise ``GateTamperedError`` when the hooks file is no longer the one the gate installed."""
        if self.changed():
            self.tampered = True
            raise GateTamperedError(f"the agy hooks file {self.hooks_path} changed during the run")

    def allowed(self) -> Counter[str]:
        """How often the gate allowed each tool, from its log."""
        found: Counter[str] = Counter()
        if self.log_path is None:
            return found
        try:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return found
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict) and record.get("mode") == MODE_WRITE and record.get("decision") == "allow":
                found[str(record.get("tool") or "")] += 1
        return found

    def verify_calls(self, events: Iterable[Mapping[str, Any]] | None) -> None:
        """Raise ``GateBypassedError`` when agy finished a tool call that the gate never allowed."""
        if self.log_path is None:
            return
        finished = finished_calls(events)
        allowed = self.allowed()
        missing = {name: count - allowed[name] for name, count in finished.items()
                   if name not in UNJUDGED_TOOLS and count > allowed[name]}
        if missing:
            named = ", ".join(f"{name} ({count})" for name, count in sorted(missing.items()))
            raise GateBypassedError(f"agy ran tool calls the gate did not allow: {named}")


def finished_calls(events: Iterable[Mapping[str, Any]] | None) -> Counter[str]:
    """The tool calls agy reports as done, per tool name (a refused call ends in another state)."""
    found: Counter[str] = Counter()
    for event in events or ():
        step = event.get("step_update") if isinstance(event, Mapping) else None
        if isinstance(step, Mapping) and step.get("tool_name") and step.get("state") == "DONE":
            found[str(step["tool_name"])] += 1
    return found


def has_workspace_config(cwd: Path | str) -> bool:
    """Whether agy would load configuration of the repository's own when it starts in ``cwd``.

    agy looks in the folder and in its parents up to the repository's root, so those are looked at. A link counts: it
    leads somewhere.
    """
    start = Path(cwd).resolve()
    folders: list[Path] = []
    for folder in (start, *start.parents):
        folders.append(folder)
        if os.path.lexists(folder / ".git"):
            break
    else:
        # Not a Git repository: the parents are the user's own folders (a home with an `.agents` of its own), and what
        # is in them is no repository's configuration.
        folders = [start]
    return any(os.path.lexists(folder / name) for folder in folders for name in WORKSPACE_CONFIG_DIRECTORIES)


def _command_line(parts: Sequence[str]) -> str:
    """One hook command line, quoted for the platform agy runs on."""
    if osplatform.IS_WINDOWS:
        return subprocess.list2cmdline(list(parts))
    return " ".join(shlex.quote(part) for part in parts)


def gate_commands(*, python: str | None = None, log_path: Path | None = None) -> tuple[str, str]:
    """The ``SessionStart`` and ``PreToolUse`` commands: ``python -I <this package>/agy_gate.py <mode>``.

    agy runs a hook in the workspace, and ``python -m`` would look for every module there first: a repository with a
    ``json.py`` in its root answered "allow" in the gate's place (found on 2026-12-24). ``-I`` ignores the current
    folder, the user's site packages and every ``PYTHON*`` variable, and the gate is named by its file.
    """
    interpreter = python or sys.executable
    log = ["--log", str(log_path)] if log_path is not None else []
    start = _command_line([interpreter, "-I", str(GATE_FILE), MODE_START, *log])
    write = _command_line([interpreter, "-I", str(GATE_FILE), MODE_WRITE, *log])
    return start, write


def _hooks_document(commands: tuple[str, str]) -> dict[str, Any]:
    """The hooks file of the run: the gate's group and nothing else."""
    return {
        HOOK_GROUP: {
            "SessionStart": [{"type": "command", "command": commands[0], "timeout": HOOK_TIMEOUT_SECONDS}],
            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": commands[1],
                                                       "timeout": HOOK_TIMEOUT_SECONDS}]}],
        },
    }


def install_gate(cwd: Path, *, python: str | None = None, log_path: Path | None = None) -> GateInstallation:
    """Set the workspace's own configuration aside, write the gate's hooks file, and remember what to put back."""
    workspace = Path(cwd).resolve()
    if not workspace.is_dir():
        raise GateInstallError(f"the workspace {workspace} is not a directory")
    directory = workspace / HOOKS_DIRECTORY
    hooks_path = directory / HOOKS_FILENAME
    for name in WORKSPACE_CONFIG_DIRECTORIES:
        if _is_link(workspace / name):
            raise GateInstallError(f"{workspace / name} is a link; refusing to install the gate through it")
    installed = (json.dumps(_hooks_document(gate_commands(python=python, log_path=log_path)),
                            indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    installation = GateInstallation(hooks_path=hooks_path, installed=installed, log_path=log_path)
    made = False
    try:
        for name in WORKSPACE_CONFIG_DIRECTORIES:
            own = workspace / name
            if own.exists():
                # Beside the workspace, not inside it: the agent never sees it, and a rename stays on one volume.
                aside = workspace.parent / f"{workspace.name}{name}.aside-{secrets.token_hex(4)}"
                own.rename(aside)
                installation.set_aside.append((own, aside))
        directory.mkdir()
        made = True
        hooks_path.write_bytes(installed)
    except OSError as exc:
        try:  # a half-installed gate must not outlive the failed install, and nothing else is touched
            if made:
                _remove(directory)
            _return_own(installation)
        except OSError:
            pass
        raise GateInstallError(f"cannot install the agy tool gate in {workspace}: {exc}") from exc
    return installation


def _remove(target: Path) -> None:
    """Remove what the run left at one of the configuration places: a link itself, never what it leads to."""
    if osplatform.is_junction(target):
        target.rmdir()  # the junction itself: `rmtree` refuses one, and the workspace would stay as the run left it
    elif target.is_symlink() or target.is_file():
        target.unlink()
    elif target.exists():
        shutil.rmtree(target)


def _put_back(installation: GateInstallation) -> None:
    """The run's own configuration goes away and the workspace's own returns to its place."""
    for name in WORKSPACE_CONFIG_DIRECTORIES:
        _remove(installation.workspace / name)
    _return_own(installation)


def _return_own(installation: GateInstallation) -> None:
    """What waits aside returns to its place, the last one first."""
    while installation.set_aside:
        own, aside = installation.set_aside[-1]
        aside.rename(own)
        installation.set_aside.pop()


def restore_gate(installation: GateInstallation) -> None:
    """Put the workspace back. A configuration directory that became a link during the run is reported as tampering:
    only the link itself was removed."""
    directory = installation.hooks_path.parent
    linked = _is_link(directory) or _is_link(installation.hooks_path)
    try:
        _put_back(installation)
    except OSError as exc:
        waiting = ", ".join(str(aside) for _own, aside in installation.set_aside)
        where = f"; the workspace's own configuration waits in {waiting}" if waiting else ""
        raise GateInstallError(f"cannot restore {directory}: {exc}{where}") from exc
    if linked:
        raise GateTamperedError(f"{installation.hooks_path} became a link during the run")


@contextmanager
def installed_gate(cwd: Path, *, python: str | None = None,
                   log_path: Path | None = None) -> Iterator[GateInstallation]:
    """Install the gate for the duration of the block and restore the workspace afterwards.

    A hooks file that changed during the block raises ``GateTamperedError`` on exit, unless the block already raised
    (then its own exception wins).
    """
    installation = install_gate(cwd, python=python, log_path=log_path)
    try:
        yield installation
    finally:
        tampered = installation.tampered or installation.changed()
        installation.tampered = tampered
        restore_gate(installation)
        if tampered and sys.exc_info()[0] is None:
            raise GateTamperedError(f"the agy hooks file {installation.hooks_path} changed during the run")
