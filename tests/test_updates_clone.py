"""ADR 0025 §5: a copy that ``pip install .`` made inside a clone is a source of its own kind.

The README used to offer a clone and ``python -m pip install .``, and such an installation answered ``UNSUPPORTED``
for ever: the PEP 610 record named a folder, and a folder was read as "no origin". It is a Git checkout with an
origin, so there is something to ask — the checkout is asked like any other, and the copy is installed again from it.

Git repositories here are real temporary ones (``git`` is available) because the ``.git`` reader, the blockers and the
copy comparison are exactly what must work against a real repository. The origin's answer, the spawn, the database
backup and the clock are injected: no test asks a network, runs an installer or starts an Engine.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import updates  # noqa: E402
from test_updates import (  # noqa: E402
    A,
    B,
    C,
    D,
    NOW,
    REMOTE,
    FakeSpawn,
    _fake_backup,
    _git,
    _make_repo,
    _record_origin_head,
    _which,
    answering,
    git_aware,
    ls_remote,
    needs_git,
)


# --- helpers ---------------------------------------------------------------------------------------------------------

def _dir_meta(folder: Path, *, editable: bool = False) -> dict[str, Any]:
    """The PEP 610 ``direct_url.json`` that ``pip install <folder>`` writes (``dir_info``, not ``vcs_info``)."""
    return {"url": Path(folder).as_uri(), "dir_info": {"editable": True} if editable else {}}


def _installed_copy(tmp_path: Path, repo: Path, *, name: str = "agi_maestro") -> Path:
    """The environment a copy of the checkout was installed into: ``site-packages`` holds the files, copied."""
    installed = tmp_path / "env" / "Lib" / "site-packages" / name
    shutil.copytree(repo / "src" / name, installed)
    return installed


def _clone_source(repo: Path, *, commit: str | None, **fields: Any) -> updates.InstallSource:
    """The source of a copy installed from this checkout."""
    base: dict[str, Any] = {"kind": updates.KIND_CLONE, "url": REMOTE, "path": str(repo), "branch": "main",
                            "commit": commit}
    base.update(fields)
    return updates.InstallSource(**base)


def _venv(repo: Path, *, ignored: bool) -> None:
    """A virtual environment inside the checkout, the way the README's clone commands create ``<checkout>/.venv``."""
    if ignored:
        (repo / ".gitignore").write_text(".venv/\n", encoding="utf-8")
        _git(repo, "add", ".gitignore")
        _git(repo, "commit", "-q", "-m", "ignore the environment")
    for relative in ("pyvenv.cfg", "Scripts/python.exe", "Lib/site-packages/agi_maestro/__init__.py"):
        target = repo / ".venv" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# a file of the environment\n", encoding="utf-8")


# --- where the program came from --------------------------------------------------------------------------------------

@needs_git
def test_a_copy_installed_from_a_clone_is_its_own_kind(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    head = _git(repo, "rev-parse", "HEAD")

    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))

    assert found.kind == "clone" == updates.KIND_CLONE
    assert found.url == REMOTE and found.remote is True
    assert found.branch == "main" and found.path == str(repo)
    # The copy's files are the checkout's files, so the installed commit is that HEAD.
    assert found.commit == head
    assert found.pinned is False
    assert "installed with pip" in found.reason and "Git checkout" in found.reason and "branch main" in found.reason
    assert found.as_document()["kind"] == "clone"


@needs_git
def test_the_installed_commit_is_unknown_after_the_folder_moved(tmp_path: Path) -> None:
    """``pip install`` copied the files: the checkout may have moved, and then the copy is of no commit we can name."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    (repo / "src" / "agi_maestro" / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "a newer commit")

    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))

    assert found.kind == "clone" and found.commit is None
    assert found.branch == "main" and found.url == REMOTE
    assert "moved since" in found.reason


@needs_git
def test_the_same_files_with_other_line_endings_are_the_same_commit(tmp_path: Path) -> None:
    """The copy ``pip`` made of a checkout with CRLF files is that checkout's commit, not an unknown one."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    head_commit = _git(repo, "rev-parse", "HEAD")
    # The checkout is read with LF here and the copy holds the CRLF bytes git wrote on this computer.
    repo.joinpath("src", "agi_maestro", "__init__.py").write_bytes(b'__version__ = "0.1.0.dev0"\n')
    installed.joinpath("__init__.py").write_bytes(b'__version__ = "0.1.0.dev0"\r\n')
    assert updates._package_digest(repo / "src" / "agi_maestro") == updates._package_digest(installed)

    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))

    assert found.kind == "clone" and found.commit == head_commit


@needs_git
def test_a_folder_that_is_gone_stays_unsupported_and_says_what_to_do(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(updates, "_project_address", lambda *args, **kwargs: None)

    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env",
                                   direct_url=_dir_meta(tmp_path / "gone"))

    assert found.kind == "unknown"
    assert "is gone" in found.reason
    assert "install it again" in found.reason and "README" in found.reason
    document = updates.check(tmp_path / "home", now=NOW, run=answering(""), config={}, source=found,
                             version="0.1.0")
    assert document["status"] == "UNSUPPORTED"


@needs_git
def test_a_folder_that_is_no_checkout_stays_unsupported_and_says_what_to_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(updates, "_project_address", lambda *args, **kwargs: REMOTE)
    folder = tmp_path / "unpacked"
    folder.mkdir()

    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=_dir_meta(folder))

    assert found.kind == "unknown"
    assert "not a Git checkout" in found.reason
    # The project's own address is what the advice names when the folder cannot name one.
    assert f"install it again with `uv tool install git+{REMOTE}`" in found.reason


@needs_git
def test_a_checkout_without_an_origin_stays_unsupported_and_says_what_to_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(updates, "_project_address", lambda *args, **kwargs: None)
    repo = _make_repo(tmp_path)
    installed = _installed_copy(tmp_path, repo)

    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))

    assert found.kind == "unknown"
    assert "no origin remote" in found.reason
    assert "install it again" in found.reason and "README" in found.reason


def test_the_advice_names_the_origin_it_knows() -> None:
    assert updates._reinstall_hint("https://github.com/owner/repo.git") == (
        "install it again with `uv tool install git+https://github.com/owner/repo.git`"
    )
    # A credential in the origin never reaches the sentence.
    assert "sekret" not in updates._reinstall_hint("https://owner:sekret@github.com/owner/repo.git")


def test_the_advice_points_at_the_readme_when_no_address_is_known(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(updates, "_project_address", lambda *args, **kwargs: None)
    hint = updates._reinstall_hint()
    assert "install it again" in hint and "README" in hint and "://" not in hint


def test_an_editable_record_keeps_the_plain_answer(tmp_path: Path) -> None:
    """``pip install -e .`` runs from the checkout itself, so a ``dir_info`` that says editable is not a copy."""
    meta = {"url": (tmp_path / "src").as_uri(), "dir_info": {"editable": True}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert found.kind == "unknown" and "no origin" in found.reason


def test_a_folder_name_with_a_space_is_read_from_the_record(tmp_path: Path) -> None:
    """The folder is a ``file://`` URL, and the sentence for the owner names the folder, not the URL."""
    folder = tmp_path / "my tools" / "agi-maestro"
    folder.mkdir(parents=True)
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env",
                                   direct_url={"url": folder.as_uri(), "dir_info": {}})
    assert found.kind == "unknown"
    assert str(folder) in found.reason and "%20" not in found.reason
    assert updates._folder_from_url("") is None
    assert updates._folder_from_url("relative/folder") is None


# --- what the check answers -------------------------------------------------------------------------------------------

@needs_git
def test_the_check_of_an_unchanged_copy_asks_the_checkouts_own_origin(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))
    head = _git(repo, "rev-parse", "HEAD")

    settled = answering(ls_remote((head, "refs/heads/main")))
    document = updates.check(tmp_path / "home", now=NOW, run=settled, config={}, source=found, version="0.1.0")

    assert document["status"] == "UP_TO_DATE"
    call = settled.calls[0]
    assert call["command"] == ["git", "ls-remote", "--tags", "--heads", "origin"]
    assert call["cwd"] == str(repo)

    moved = answering(ls_remote((C, "refs/heads/main")))
    newer = updates.check(tmp_path / "other", now=NOW, run=moved, config={}, source=found, version="0.1.0")
    assert newer["status"] == "AVAILABLE"
    assert newer["available"] == {"version": None, "tag": None, "commit": C}
    assert newer["installed"]["commit"] == head


@needs_git
def test_a_copy_the_folder_has_moved_away_from_names_the_command_that_settles_it(tmp_path: Path) -> None:
    """What runs is no commit that could be put back, so no update is offered that would be refused when it starts."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    (repo / "src" / "agi_maestro" / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "a newer commit")
    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))
    run = answering(ls_remote((C, "refs/heads/main")))

    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=found, version="0.1.0")

    assert document["status"] == "UNSUPPORTED"
    assert document["installed"] == {"version": "0.1.0", "commit": None}
    assert document["available"] is None
    assert f'python -m pip install "{found.path}"' in document["reason"]
    assert run.calls == []  # the answer is the folder itself, so nothing was asked
    assert json.loads(updates.state_path(tmp_path / "home").read_text(encoding="utf-8"))["status"] == "UNSUPPORTED"

    started = updates.start_update(tmp_path / "home", tmp_path / "db", now=NOW, run=run, spawn=lambda *a, **k: None,
                                   backup=lambda *a, **k: pytest.fail("nothing is backed up for nothing"),
                                   source=found, env_python="python")
    assert started["status"] != "STARTED"


@needs_git
def test_a_copy_follows_the_branch_of_its_own_checkout(tmp_path: Path) -> None:
    """The origin's default branch is not the branch this copy was installed from."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    _git(repo, "checkout", "-q", "-b", "release")
    installed = _installed_copy(tmp_path, repo)
    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))
    assert found.branch == "release"

    run = answering(ls_remote((C, "refs/heads/main"), (D, "refs/heads/release")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=found, version="0.1.0")

    assert document["status"] == "AVAILABLE"
    assert document["available"]["commit"] == D


# --- the identity of the code on disk ---------------------------------------------------------------------------------

@needs_git
def test_the_build_id_of_a_copy_follows_its_files_and_not_the_folder(tmp_path: Path) -> None:
    """The Engine restarts when the installed files change — not when the checkout moves without an install."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    installed = _installed_copy(tmp_path, repo)
    found = updates.install_source(package_root=installed, prefix=tmp_path / "env", direct_url=_dir_meta(repo))

    first = updates.build_id(source=found, package_root=installed)
    assert first == f"files:{updates._package_digest(installed)}"

    # The checkout moves on and nothing is installed: the code that runs is untouched.
    (repo / "README.md").write_text("moved on\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "the checkout moves")
    assert updates.build_id(source=found, package_root=installed) == first

    # The same file written with the other line endings is the same code.
    target = installed / "__init__.py"
    target.write_bytes(target.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert updates.build_id(source=found, package_root=installed) == first

    # An install that brings new files is new code.
    (installed / "extra.py").write_text("x = 1\n", encoding="utf-8")
    assert updates.build_id(source=found, package_root=installed) != first


def test_a_build_id_of_a_copy_ignores_what_a_build_writes(tmp_path: Path) -> None:
    installed = tmp_path / "agi_maestro"
    (installed / "__pycache__").mkdir(parents=True)
    (installed / "__init__.py").write_text('__version__ = "0.1.0"\n', encoding="utf-8")
    (installed / "__pycache__" / "__init__.cpython-311.pyc").write_bytes(b"bytecode")
    (installed / "notes.dat").write_text("not code either\n", encoding="utf-8")

    assert updates._package_files(installed) == [installed / "__init__.py"]
    assert updates._package_digest(installed) is not None
    assert updates._package_digest(tmp_path / "gone") is None


# --- the commands, per kind -------------------------------------------------------------------------------------------

def test_the_commands_of_a_copy_fetch_fast_forward_and_install_the_folder(tmp_path: Path) -> None:
    folder = str(tmp_path / "repo")
    found = _clone_source(Path(folder), commit=A)

    steps = updates.install_steps(found, {"commit": B}, env_python="python", branch="main")

    assert [step["command"][:2] for step in steps] == [["git", "fetch"], ["git", "merge"], ["python", "-m"]]
    assert all(step["cwd"] == folder for step in steps[:2])
    assert steps[1]["command"][-1] == B
    assert steps[2] == {"command": ["python", "-m", "pip", "install", folder], "cwd": None,
                        "timeout": updates.INSTALL_TIMEOUT_SECONDS}
    # The pip kind's own step has the same shape: one implementation, not a second one.
    pip = updates.install_steps(_pip(), {}, env_python="python", branch="main")[0]
    assert pip["timeout"] == steps[2]["timeout"] and pip["cwd"] == steps[2]["cwd"]


def test_the_rollback_of_a_copy_resets_the_checkout_and_installs_it_again(tmp_path: Path) -> None:
    folder = str(tmp_path / "repo")
    found = _clone_source(Path(folder), commit=None)

    steps = updates.rollback_steps(found, A, env_python="python")

    assert steps[0]["command"] == ["git", "reset", "--keep", A] and steps[0]["cwd"] == folder
    assert "--hard" not in steps[0]["command"]
    assert steps[1]["command"] == ["python", "-m", "pip", "install", "--force-reinstall", "--no-deps", folder]


def test_the_copy_commands_need_a_folder_and_a_commit(tmp_path: Path) -> None:
    with pytest.raises(updates.UpdateConfigError, match="cannot be rolled back"):
        updates.rollback_steps(_clone_source(tmp_path, commit=None), None)
    with pytest.raises(updates.UpdateConfigError, match="folder this copy was installed from"):
        updates.install_steps(_clone_source(tmp_path, commit=A, path=None), {"commit": B}, env_python="python")


def test_the_copy_commands_use_the_environments_python(tmp_path: Path) -> None:
    venv_python = str(tmp_path / ".venv" / "Scripts" / "python.exe")
    found = _clone_source(tmp_path, commit=A)
    install = updates.install_steps(found, {}, env_python=venv_python, branch="main")
    rollback = updates.rollback_steps(found, A, env_python=venv_python)
    assert install[2]["command"][0] == venv_python
    assert rollback[1]["command"][0] == venv_python


def _pip() -> updates.InstallSource:
    return updates.InstallSource(kind=updates.KIND_PIP, url=REMOTE, requested="main", commit=A)


# --- the blockers -----------------------------------------------------------------------------------------------------

@needs_git
def test_a_copy_has_the_blockers_of_a_checkout(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    assert updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=head),
                            which=_which, env_python=sys.executable) == []

    (repo / "README.md").write_text("changed by hand\n", encoding="utf-8")
    dirty = updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=head),
                             which=_which, env_python=sys.executable)
    assert any("uncommitted changes" in answer for answer in dirty), dirty


@needs_git
def test_a_copy_on_another_branch_than_the_remote_default_is_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    _record_origin_head(repo, "main")
    _git(repo, "checkout", "-q", "-b", "topic")
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=None,
                                                                                     branch="topic"),
                               which=_which, env_python=sys.executable)
    assert any("'topic'" in answer and "'main'" in answer for answer in answers), answers


@needs_git
def test_a_copy_that_cannot_fast_forward_is_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    _git(repo, "checkout", "-q", "--orphan", "other")
    (repo / "other.txt").write_text("other\n", encoding="utf-8")
    _git(repo, "add", "other.txt")
    _git(repo, "commit", "-q", "-m", "an unrelated root")
    other = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    state = {"available": {"version": "1.0.0", "tag": "v1.0.0", "commit": other}}

    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=None),
                               state=state, which=_which, env_python=sys.executable)

    assert any("cannot fast-forward" in answer for answer in answers), answers


def test_a_copy_needs_git_and_the_environments_python(tmp_path: Path) -> None:
    found = _clone_source(tmp_path, commit=A)
    without_git = updates.blockers(tmp_path / "home", tmp_path / "none.db", found, which=lambda name: None,
                                   env_python=sys.executable)
    assert any("git was not found on PATH" in answer for answer in without_git), without_git
    without_python = updates.blockers(tmp_path / "home", tmp_path / "none.db", found, which=_which,
                                      env_python=str(tmp_path / "gone" / "python"))
    assert any("pip cannot be run" in answer for answer in without_python), without_python


# --- a virtual environment inside the checkout (what the README's commands create) ------------------------------------

@needs_git
def test_a_venv_gitignores_is_not_a_change(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    _venv(repo, ignored=True)

    assert updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=head),
                            which=_which, env_python=sys.executable) == []
    checkout = updates.InstallSource(kind=updates.KIND_CHECKOUT, url=REMOTE, path=str(repo), branch="main",
                                     commit=head)
    assert updates.blockers(tmp_path / "home", tmp_path / "none.db", checkout, which=_which,
                            env_python=sys.executable) == []


@needs_git
def test_a_venv_that_gitignore_does_not_cover_is_a_clear_blocker(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    _venv(repo, ignored=False)

    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=head),
                               which=_which, env_python=sys.executable)

    assert any("virtual environment (.venv)" in answer and ".gitignore" in answer for answer in answers), answers
    assert not any("uncommitted changes" in answer for answer in answers), answers


@needs_git
def test_an_untracked_file_that_is_not_an_environment_is_left_alone(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    (repo / "notes.txt").write_text("a note\n", encoding="utf-8")

    assert updates.blockers(tmp_path / "home", tmp_path / "none.db", _clone_source(repo, commit=head),
                            which=_which, env_python=sys.executable) == []


# --- the whole plan ---------------------------------------------------------------------------------------------------

@needs_git
def test_start_update_of_a_copy_fetches_then_installs_the_folder(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    home = tmp_path / "home"
    spawn = FakeSpawn(pid=os.getpid())

    document = updates.start_update(
        home, tmp_path / "db", now=NOW, run=git_aware((C, "refs/heads/main")), spawn=spawn,
        backup=_fake_backup([]), source=_clone_source(repo, commit=head), env_python=sys.executable,
        base_python=sys.executable, which=_which,
    )

    assert document["status"] == "STARTED", document.get("reason")
    plan = json.loads(updates.plan_path(home, document["id"]).read_text(encoding="utf-8"))
    assert [step["command"][:2] for step in plan["install"]] == [
        ["git", "fetch"], ["git", "merge"], [sys.executable, "-m"],
    ]
    assert plan["install"][1]["command"][-1] == C
    assert plan["install"][2]["command"] == [sys.executable, "-m", "pip", "install", str(repo)]
    assert all(step["cwd"] == str(repo) for step in plan["install"][:2])
    assert plan["rollback"][0]["command"] == ["git", "reset", "--keep", head]
    assert plan["rollback"][1]["command"] == [sys.executable, "-m", "pip", "install", "--force-reinstall",
                                              "--no-deps", str(repo)]
    assert document["to"]["commit"] == C


@needs_git
def test_the_helper_of_a_copy_runs_outside_the_venv_inside_the_checkout(tmp_path: Path) -> None:
    """The environment that is replaced lives in the checkout: the helper must not run from it."""
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    _venv(repo, ignored=True)
    venv_python = repo / ".venv" / "Scripts" / "python.exe"
    home = tmp_path / "home"
    spawn = FakeSpawn(pid=os.getpid())

    document = updates.start_update(
        home, tmp_path / "db", now=NOW, run=git_aware((C, "refs/heads/main")), spawn=spawn,
        backup=_fake_backup([]), source=_clone_source(repo, commit=head), env_python=str(venv_python),
        base_python=sys.executable, which=_which,
    )

    assert document["status"] == "STARTED", document.get("reason")
    plan = json.loads(updates.plan_path(home, document["id"]).read_text(encoding="utf-8"))
    assert plan["install"][2]["command"][0] == str(venv_python)   # installed into the environment
    assert plan["python"]["base"] == sys.executable                # run by the interpreter outside it
    command = spawn.calls[0]["command"]
    assert command[0] == sys.executable and command[1] == "-I"
    assert Path(command[2]) == updates.helper_copy_path(home, document["id"])
    assert repo not in Path(command[2]).parents                    # the copy is not inside the checkout
