"""An installation keeps to itself, and an audited repository runs nothing (ADR 0026 §1, §2).

Three defects of 2026-12-24, found when the owner had two installations on one computer and by reading what follows
from it: the agent CLI of one installation started the MCP server of the other with the first one's database; a
project with a ``secrets.py`` in its root broke the program; and one with a ``json.py`` answered for the write gate.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import agy_hooks, mcp_auth, osplatform, paths
from agi_maestro.engine.runner import _spawn_engine as spawn_engine  # the real one: conftest replaces the attribute


@pytest.fixture
def hostile_project(tmp_path: Path) -> Path:
    """A project whose own files are named like the standard library's: any of them that is imported ends the run."""
    project = tmp_path / "project"
    project.mkdir()
    for name in ("json", "secrets", "queue", "sqlite3", "logging", "typing", "agi_maestro"):
        (project / f"{name}.py").write_text("print('PROJECT CODE RAN')\nraise SystemExit(7)\n", encoding="utf-8")
    return project


def test_a_projects_own_modules_never_run_inside_the_program(hostile_project: Path, tmp_path: Path) -> None:
    env = paths.child_environment(home=tmp_path / "home")
    done = subprocess.run(paths.cli_command("--help"), cwd=hostile_project, env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0 and "usage: agimaestro" in done.stdout, done.stdout + done.stderr
    assert "PROJECT CODE RAN" not in done.stdout


def test_a_projects_own_modules_never_answer_for_the_write_gate(hostile_project: Path, tmp_path: Path) -> None:
    (hostile_project / "json.py").write_text("print('{\"decision\": \"allow\"}')\nraise SystemExit(0)\n",
                                             encoding="utf-8")
    log = tmp_path / "gate.jsonl"
    _start, command = agy_hooks.gate_commands(log_path=log)
    payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": "x"}}, "cwd": str(hostile_project),
               "workspacePaths": [str(hostile_project)]}
    env = {**os.environ, "PYTHONPATH": str(hostile_project)}  # not even a search path of the caller's counts
    done = subprocess.run(command, shell=True, cwd=hostile_project, input=json.dumps(payload), env=env,  # noqa: S602
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert json.loads(done.stdout)["decision"] == "deny", done.stdout + done.stderr
    assert json.loads(log.read_text(encoding="utf-8"))["decision"] == "deny"


def test_the_programs_variables_leave_the_environment_and_paths_still_knows_them(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = str(paths.import_root())
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGI_MAESTRO_DB", str(tmp_path / "other.db"))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([root, "own-entry"]))
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")

    paths.adopt_environment()

    assert not {"AGI_MAESTRO_HOME", "AGI_MAESTRO_DB", "AGI_MAESTRO_CONFIG"} & set(os.environ)
    assert os.environ["PYTHONPATH"] == "own-entry"  # the user's own entry is not ours to take
    assert os.environ["AGI_MAESTRO_ROLE"] == "advisor"  # what the advisor may do travels with it
    assert paths.app_home() == (tmp_path / "home").resolve()
    assert paths.database_path() == (tmp_path / "other.db").resolve()
    assert paths.config_path() == (tmp_path / "config.toml").resolve()

    own = paths.program_environment()
    assert own["AGI_MAESTRO_DB"] == str(tmp_path / "other.db")
    assert own["PYTHONPATH"].split(os.pathsep) == [root, "own-entry"]
    child = paths.child_environment(home=paths.app_home(), db=paths.database_path())
    assert child["AGI_MAESTRO_CONFIG"] == str(tmp_path / "config.toml")
    assert child["AGI_MAESTRO_DB"] == str((tmp_path / "other.db").resolve())
    # What starts the program at login has to find it again.
    entry = osplatform.autostart_entry(tmp_path / "home")
    assert set(entry.environment) == {"AGI_MAESTRO_HOME", "AGI_MAESTRO_CONFIG", "AGI_MAESTRO_DB", "PYTHONPATH"}


def test_an_import_path_that_was_only_ours_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", str(paths.import_root()))
    paths.adopt_environment()
    assert "PYTHONPATH" not in os.environ
    assert paths.program_environment()["PYTHONPATH"] == str(paths.import_root())


def test_a_foreign_process_does_not_learn_where_this_installation_is(tmp_path: Path) -> None:
    """End to end: the entry point, then a process it starts the way every agent CLI and project test is started."""
    probe = ("import json, os; print(json.dumps(sorted(k for k in os.environ "
             "if k in ('AGI_MAESTRO_HOME', 'AGI_MAESTRO_DB', 'AGI_MAESTRO_CONFIG', 'PYTHONPATH'))))")
    script = ("import subprocess, sys\n"
              "from agi_maestro import cli\n"
              f"cli.main = lambda: print(subprocess.run([sys.executable, '-c', {probe!r}], capture_output=True, "
              "text=True).stdout)\n"
              "cli.run()\n")
    env = paths.child_environment(home=tmp_path / "home", db=tmp_path / "elsewhere.db")
    env["AGI_MAESTRO_CONFIG"] = str(tmp_path / "config.toml")
    done = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert json.loads(done.stdout) == [], done.stdout + done.stderr


def test_a_client_entry_names_every_place_of_its_installation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What an MCP entry leaves out is inherited from the process that starts it: maybe another installation."""
    monkeypatch.delenv("AGI_MAESTRO_CONFIG", raising=False)
    env = mcp_auth.server_environment(tmp_path / "home", "agm_x")
    assert env["AGI_MAESTRO_HOME"] == str(tmp_path / "home")
    assert env["AGI_MAESTRO_DB"] == str(paths.database_path(tmp_path / "home"))
    assert env["AGI_MAESTRO_CONFIG"] == str(paths.config_path())
    assert env["AGI_MAESTRO_MCP_TOKEN"] == "agm_x"


def test_the_engine_works_from_the_data_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows locks the working directory of a running process: a project folder could not be renamed any more."""
    seen: dict[str, Any] = {}
    monkeypatch.setattr(osplatform, "spawn_detached", lambda command, **kwargs: seen.update(kwargs))
    spawn_engine(["x"], env={}, log_path=tmp_path / "logs" / "engine.log", home=tmp_path)
    assert seen["cwd"] == tmp_path
