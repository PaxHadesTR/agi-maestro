"""ADR 0025 §5: the program knows where it was installed from, asks that origin, and updates itself through a helper
that runs outside the environment it replaces — with a rollback when the new build does not answer.

These tests never start a real installer, a real Engine or a network request. The Git repositories are real
temporary ones (a bare remote and a clone) where that is simple, because the ``.git`` reader and the checkout
blockers are exactly the parts that must work against a real repository. Everything else — the origin's answer, the
spawn, the database backup, the clock, the processes — is injected.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from agi_maestro import osplatform, paths, update_helper, updates

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
A = "a" * 40
B = "b" * 40
C = "c" * 40
D = "d" * 40
REMOTE = "https://github.com/owner/repo.git"
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


# --- the seams ------------------------------------------------------------------------------------------------------

class FakeClock:
    """A clock and a sleep that only move when the code under test says so."""

    def __init__(self, start: datetime = NOW) -> None:
        self.moment = start

    def __call__(self) -> datetime:
        return self.moment

    def sleep(self, seconds: float) -> None:
        self.moment += timedelta(seconds=float(seconds))


@pytest.fixture()
def older_installation(monkeypatch: pytest.MonkeyPatch) -> None:
    """The installed program is older than every release a test offers, whatever version this checkout has."""
    monkeypatch.setattr(updates, "installed_version", lambda *_args, **_kwargs: "0.1.0")


@pytest.fixture()
def clock() -> "FakeClock":
    """A clock and a sleep that only move when the code under test says so."""
    return FakeClock()


class Recorder:
    """The ``run`` seam: records every command and answers from a handler."""

    def __init__(self, handler: Callable[[list[str], Any], Any]) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def __call__(self, command: list[str], *, cwd: Any = None, timeout: Any = None,
                 env: Any = None) -> Any:
        self.calls.append({"command": list(command), "cwd": cwd, "timeout": timeout, "env": env})
        answer = self.handler(list(command), cwd)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> SimpleNamespace:
    """What a finished command looks like."""
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def ls_remote(*refs: tuple[str, str]) -> str:
    """``git ls-remote`` output for ``(commit, full ref name)`` pairs."""
    return "".join(f"{commit}\t{name}\n" for commit, name in refs)


def answering(text: str, *, returncode: int = 0, stderr: str = "") -> Recorder:
    """A runner that answers every command with the same ``ls-remote`` output."""
    return Recorder(lambda command, cwd: completed(returncode, text, stderr))


def failing(returncode: int = 128, stderr: str = "fatal: unable to access the remote") -> Recorder:
    """A runner that reports a failed question to the origin."""
    return Recorder(lambda command, cwd: completed(returncode, "", stderr))


def git_aware(*refs: tuple[str, str], branch: str = "main", dirty: bool = False,
              ancestor: bool = True) -> Recorder:
    """A runner that answers both the question to the origin and the questions a checkout asks git."""

    def handler(command: list[str], cwd: Any) -> Any:
        if command[:2] == ["git", "ls-remote"]:
            return completed(0, ls_remote(*refs))
        if command[:2] == ["git", "status"]:
            return completed(0, " M README.md" if dirty else "")
        if command[:3] == ["git", "symbolic-ref", "-q"]:
            return completed(0, branch)
        if command[:2] == ["git", "merge-base"]:
            return completed(0 if ancestor else 1, "")
        return completed(0, "")

    return Recorder(handler)


def source(**fields: Any) -> updates.InstallSource:
    """An install source with the fields a test names."""
    return updates.InstallSource(**fields)


# --- the configuration ----------------------------------------------------------------------------------------------

def test_update_settings_defaults_and_values() -> None:
    assert updates.UpdateSettings.from_config(None) == updates.UpdateSettings(mode="notify")
    assert updates.UpdateSettings.from_config({}).mode == "notify"
    assert updates.UpdateSettings.from_config({"update": {"mode": " AUTO "}}).mode == "auto"
    off = updates.UpdateSettings.from_config({"update": {"mode": "off"}})
    assert off.mode == "off" and off.checks is False and off.installs_by_itself is False
    auto = updates.UpdateSettings.from_config({"update": {"mode": "auto"}})
    assert auto.checks is True and auto.installs_by_itself is True


def test_update_settings_reject_a_typo() -> None:
    with pytest.raises(ValueError, match="Unknown \\[update\\] keys"):
        updates.UpdateSettings.from_config({"update": {"mode": "notify", "pin": True}})
    with pytest.raises(ValueError, match="update.mode must be one of"):
        updates.UpdateSettings.from_config({"update": {"mode": "sometimes"}})
    with pytest.raises(ValueError, match="must be a table"):
        updates.UpdateSettings.from_config({"update": "notify"})
    # The error is a ValueError, so a caller that already catches configuration errors keeps working.
    assert issubclass(updates.UpdateConfigError, ValueError)


# --- where the program came from ------------------------------------------------------------------------------------

def test_source_without_any_record_is_unknown(tmp_path: Path) -> None:
    package = tmp_path / "site-packages" / "agi_maestro"
    package.mkdir(parents=True)
    found = updates.install_source(package_root=package, prefix=tmp_path / "env", direct_url=None)
    assert found.kind == "unknown"
    assert "no record of where it came from" in found.reason
    assert found.url is None and found.remote is False


def test_source_from_a_pip_install(tmp_path: Path) -> None:
    meta = {"url": REMOTE, "vcs_info": {"vcs": "git", "requested_revision": "main", "commit_id": A}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert found.kind == "pip"
    assert found.url == REMOTE
    assert found.requested == "main" and found.commit == A
    assert found.pinned is False and found.remote is True
    assert "installed with pip" in found.reason and "branch main" in found.reason


def test_source_from_a_uv_install_with_its_receipt(tmp_path: Path) -> None:
    env = tmp_path / "env"
    env.mkdir()
    (env / "uv-receipt.toml").write_text(
        '[tool]\nrequirements = [{ name = "agi-maestro", git = "https://github.com/owner/repo" }]\n',
        encoding="utf-8",
    )
    meta = {"url": REMOTE, "vcs_info": {"vcs": "git", "requested_revision": "main", "commit_id": B}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=env, direct_url=meta)
    assert found.kind == "uv" and found.url == REMOTE and found.requested == "main"


def test_source_from_uv_with_only_a_receipt(tmp_path: Path) -> None:
    env = tmp_path / "env"
    env.mkdir()
    (env / "uv-receipt.toml").write_text(
        '[tool]\nrequirements = ["agi-maestro @ git+https://github.com/owner/repo@release"]\n',
        encoding="utf-8",
    )
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=env, direct_url=None)
    assert found.kind == "uv"
    assert found.url == "https://github.com/owner/repo"
    assert found.requested == "release"
    assert "read from the installer's receipt" in found.reason


def test_source_from_a_pipx_install(tmp_path: Path) -> None:
    env = tmp_path / "env"
    env.mkdir()
    (env / "pipx_metadata.json").write_text(
        json.dumps({"main_package": {"package_name": "agi-maestro",
                                     "package_specifier": "git+https://github.com/owner/repo@main"}}),
        encoding="utf-8",
    )
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=env, direct_url=None)
    assert found.kind == "pipx"
    assert found.url == "https://github.com/owner/repo" and found.requested == "main"


def test_source_never_keeps_a_credential(tmp_path: Path) -> None:
    meta = {"url": "https://owner:sekret-token@github.com/owner/repo.git",
            "vcs_info": {"vcs": "git", "requested_revision": "main", "commit_id": A}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert found.url == REMOTE                      # the user name and token are gone, not masked
    assert "sekret" not in json.dumps(found.as_document())
    assert "sekret" not in found.reason


def test_a_token_in_a_query_string_is_never_stored(tmp_path: Path) -> None:
    # A URL that carries a token in its query is a secret as a whole: the program keeps the parameter's name and
    # nothing else, the way every other address with a credential in it is treated.
    meta = {"url": f"{REMOTE}?private_token=abc123",
            "vcs_info": {"vcs": "git", "requested_revision": "main", "commit_id": A}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert "abc123" not in json.dumps(found.as_document())
    assert "abc123" not in found.reason


def test_source_from_a_local_directory_has_no_origin(tmp_path: Path) -> None:
    meta = {"url": (tmp_path / "src").as_uri(), "dir_info": {"editable": True}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert found.kind == "unknown"
    assert "no origin" in found.reason


def test_source_from_another_vcs_is_not_handled(tmp_path: Path) -> None:
    meta = {"url": "https://hg.example.com/o/r", "vcs_info": {"vcs": "hg", "requested_revision": "default"}}
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=meta)
    assert found.kind == "unknown" and "hg repository" in found.reason


def test_a_site_packages_inside_a_repository_is_not_a_checkout(tmp_path: Path) -> None:
    """A virtual environment created inside a repository must not look like the program's own checkout."""
    repo = tmp_path / "repo"
    package = repo / ".venv" / "lib" / "python3.11" / "site-packages" / "agi_maestro"
    package.mkdir(parents=True)
    (repo / ".git").mkdir()
    found = updates.install_source(package_root=package, prefix=tmp_path / "env", direct_url=None)
    assert found.kind == "unknown"


@needs_git
def test_source_from_a_git_checkout(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    package = repo / "src" / "agi_maestro"
    found = updates.install_source(package_root=package, prefix=tmp_path / "env", direct_url=None)
    head = _git(repo, "rev-parse", "HEAD")
    assert found.kind == "checkout"
    assert found.path == str(repo)
    assert found.branch == "main"
    assert found.commit == head
    assert found.url == REMOTE
    assert "Git checkout" in found.reason
    assert updates.build_id(source=found) == f"git:{head}"  # read without starting git


@needs_git
def test_a_checkout_without_an_origin_says_so(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    found = updates.install_source(package_root=repo / "src" / "agi_maestro", prefix=tmp_path / "env",
                                   direct_url=None)
    assert found.kind == "checkout" and found.url is None
    assert "no origin remote" in found.reason
    assert found.remote is False


# --- build_id -------------------------------------------------------------------------------------------------------

def _bare_git_dir(root: Path, *, head: str, refs: dict[str, str] | None = None,
                  packed: dict[str, str] | None = None) -> Path:
    """A work tree with hand-written ``.git`` files, so build_id is tested without git."""
    git_dir = root / ".git"
    (git_dir / "refs" / "heads").mkdir(parents=True)
    (git_dir / "HEAD").write_text(head + "\n", encoding="utf-8")
    for name, commit in (refs or {}).items():
        target = git_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(commit + "\n", encoding="utf-8")
    if packed:
        lines = ["# pack-refs with: peeled fully-peeled sorted"]
        lines.extend(f"{commit} {name}" for name, commit in packed.items())
        (git_dir / "packed-refs").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return git_dir


def test_build_id_reads_the_branch_ref_without_git(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _bare_git_dir(root, head="ref: refs/heads/main", refs={"refs/heads/main": A})
    found = source(kind="checkout", path=str(root), branch="main", commit=A, url=REMOTE)
    assert updates.build_id(source=found) == f"git:{A}"


def test_build_id_reads_a_detached_head(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _bare_git_dir(root, head=B)
    found = source(kind="checkout", path=str(root), branch=None, commit=B, url=REMOTE)
    assert updates.build_id(source=found) == f"git:{B}"


def test_build_id_reads_packed_refs(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _bare_git_dir(root, head="ref: refs/heads/main", packed={"refs/heads/main": C})
    found = source(kind="checkout", path=str(root), branch="main", commit=C, url=REMOTE)
    assert updates.build_id(source=found) == f"git:{C}"


def test_build_id_reads_a_linked_worktree(tmp_path: Path) -> None:
    main_repo = tmp_path / "main"
    git_dir = main_repo / ".git" / "worktrees" / "linked"
    git_dir.mkdir(parents=True)
    (main_repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (main_repo / ".git" / "refs" / "heads" / "main").write_text(D + "\n", encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "commondir").write_text("../..\n", encoding="utf-8")
    worktree = tmp_path / "linked"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {git_dir.as_posix()}\n", encoding="utf-8")
    found = source(kind="checkout", path=str(worktree), branch="main", commit=D, url=REMOTE)
    assert updates.build_id(source=found) == f"git:{D}"


def test_build_id_is_cached_by_modification_time(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    git_dir = _bare_git_dir(root, head="ref: refs/heads/main", refs={"refs/heads/main": A})
    found = source(kind="checkout", path=str(root), branch="main", commit=A, url=REMOTE)
    assert updates.build_id(source=found) == f"git:{A}"
    # The same files give the same answer without reading them again: the cache holds it.
    assert updates.build_id(source=found) == f"git:{A}"
    ref = git_dir / "refs" / "heads" / "main"
    ref.write_text(B + "\n", encoding="utf-8")
    later = (NOW + timedelta(hours=1)).timestamp()
    os.utime(ref, (later, later))
    assert updates.build_id(source=found) == f"git:{B}"


def test_build_id_never_raises(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    (root / ".git").mkdir(parents=True)  # a .git directory with nothing in it
    found = source(kind="checkout", path=str(root), branch=None, commit=None, url=REMOTE)
    identity = updates.build_id(source=found)
    assert identity.startswith("version:")
    # A checkout path that does not exist at all is still answered, not raised.
    missing = source(kind="checkout", path=str(tmp_path / "gone"), branch=None, commit=None, url=REMOTE)
    assert updates.build_id(source=missing).startswith("version:")


def test_build_id_uses_the_installed_commit_or_the_version(tmp_path: Path) -> None:
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "__init__.py").write_text('__version__ = "0.1.0.dev0"\n', encoding="utf-8")
    installed = source(kind="pip", url=REMOTE, requested="main", commit=A)
    assert updates.build_id(source=installed) == f"commit:{A}"
    versioned = updates.build_id(source=source(kind="pip", url=REMOTE), package_root=package)
    assert versioned == "version:0.1.0.dev0"


def test_build_id_tells_two_commits_of_one_version_apart(tmp_path: Path) -> None:
    """platform-3: pip writes no file whose mtime moves, so a manual same-version upgrade waited for a restart."""
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "__init__.py").write_text('__version__ = "0.1.0.dev0"\n', encoding="utf-8")
    updates._BUILD_ID_CACHE.clear()
    first = updates.build_id(source=source(kind="pip", url=REMOTE, requested=None, commit=A), package_root=package)
    second = updates.build_id(source=source(kind="pip", url=REMOTE, requested=None, commit=C), package_root=package)

    assert first == f"commit:{A}" and second == f"commit:{C}"
    assert first != second


# --- the version order and the tags ---------------------------------------------------------------------------------

def test_versions_are_ordered_like_pep_440() -> None:
    def key(text: str) -> Any:
        parsed = updates.parse_version(text)
        assert parsed is not None, text
        return parsed.key()

    assert key("1.9.0") < key("1.10.0") < key("1.10.1")
    assert key("2.0.0.dev1") < key("2.0.0a1") < key("2.0.0b2") < key("2.0.0rc1") < key("2.0.0")
    assert key("1.2.3") < key("1.2.3.post1")
    assert key("v1.2.3") == key("1.2.3")
    assert key("1.2") == key("1.2.0")
    assert updates.parse_version("main") is None
    assert updates.parse_version("release-2024-01-01") is None
    assert updates.parse_version("") is None


def test_release_tags_are_taken_in_version_order() -> None:
    refs = {
        "refs/tags/v1.9.0": A,
        "refs/tags/v1.10.0": B,
        "refs/tags/v1.10.1rc1": C,
        "refs/tags/v1.10.1": D,
        "refs/tags/1.11.0": A,          # no `v`: not a release tag of this program
        "refs/tags/v2024-01-01": B,     # not a version
        "refs/heads/main": C,
    }
    tags = updates._release_tags(refs)
    assert [tag for _, tag, _ in tags] == ["v1.9.0", "v1.10.0", "v1.10.1rc1", "v1.10.1"]
    assert tags[-1][2] == D


def test_a_peeled_tag_uses_the_commit_it_points_at() -> None:
    text = ls_remote((A, "refs/tags/v1.0.0"), (B, "refs/tags/v1.0.0^{}"))
    assert updates._parse_ls_remote(text)["refs/tags/v1.0.0"] == B


def test_pinned_revisions_are_recognised() -> None:
    assert updates.is_pinned("v1.2.3") is True
    assert updates.is_pinned("1.2.3rc1") is True
    assert updates.is_pinned(A[:7]) is True
    assert updates.is_pinned("main") is False
    assert updates.is_pinned("") is False
    assert updates.is_pinned(None) is False


# --- real temporary repositories ------------------------------------------------------------------------------------

def _git(cwd: Path, *args: str) -> str:
    """Run git in a checkout and answer its trimmed output."""
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def _make_repo(root: Path, *, origin: str | None = None) -> Path:
    """A real repository with one commit on ``main``, and the package where a checkout keeps it."""
    repo = root / "repo"
    package = repo / "src" / "agi_maestro"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "0.1.0.dev0"\n', encoding="utf-8")
    (repo / "README.md").write_text("repo\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "branch", "-M", "main")
    if origin:
        _git(repo, "remote", "add", "origin", origin)
    return repo


def _record_origin_head(repo: Path, branch: str = "main") -> None:
    """What ``git remote set-head origin main`` writes, written by hand so no fetch is needed."""
    target = repo / ".git" / "refs" / "remotes" / "origin" / "HEAD"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"ref: refs/remotes/origin/{branch}\n", encoding="utf-8")


def _pip_source(**fields: Any) -> updates.InstallSource:
    base = {"kind": "pip", "url": REMOTE, "requested": "main", "commit": A}
    base.update(fields)
    return updates.InstallSource(**base)


def _checkout_source(repo: Path, **fields: Any) -> updates.InstallSource:
    base = {"kind": "checkout", "url": REMOTE, "path": str(repo), "branch": "main", "commit": A}
    base.update(fields)
    return updates.InstallSource(**base)


# --- check ----------------------------------------------------------------------------------------------------------

def test_check_finds_a_newer_release_tag(tmp_path: Path) -> None:
    home = tmp_path / "home"
    run = answering(ls_remote((C, "refs/tags/v0.2.0"), (A, "refs/heads/main")))
    document = updates.check(home, now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "AVAILABLE"
    assert document["available"] == {"version": "0.2.0", "tag": "v0.2.0", "commit": C}
    assert document["installed"] == {"version": "0.1.0", "commit": A}
    assert document["checked_at"] == "2026-12-23T12:00:00+00:00"
    assert document["offline"] is False
    assert document["source"]["kind"] == "pip"
    call = run.calls[0]
    assert call["command"] == ["git", "ls-remote", "--tags", "--heads", REMOTE]
    assert call["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert call["timeout"] == updates.CHECK_TIMEOUT_SECONDS
    assert json.loads(updates.state_path(home).read_text(encoding="utf-8")) == document
    assert list(home.glob("update-state.json.*")) == []  # the write is atomic, and leaves no temporary file


def test_check_says_up_to_date(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(),
                             version="0.2.0")
    assert document["status"] == "UP_TO_DATE"
    assert document["available"] is None


def test_check_follows_the_branch_when_there_is_no_release_tag(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/heads/main")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "AVAILABLE"
    assert document["available"] == {"version": None, "tag": None, "commit": C}
    assert "has moved" in document["reason"]


def test_check_says_up_to_date_at_the_branch_head(tmp_path: Path) -> None:
    run = answering(ls_remote((A, "refs/heads/main")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "UP_TO_DATE"


def test_check_does_not_compare_a_commit_it_does_not_know(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/heads/main")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(commit=None),
                             version="0.1.0")
    assert document["status"] == "UP_TO_DATE"
    assert "not recorded" in document["reason"]


def test_a_pinned_tag_or_commit_has_no_update(tmp_path: Path) -> None:
    for pinned in ("v0.2.0", A):
        run = answering(ls_remote((C, "refs/tags/v0.3.0")))
        document = updates.check(tmp_path / ("home-" + pinned[:4]), now=NOW, run=run, config={},
                                 source=_pip_source(requested=pinned), version="0.1.0")
        assert document["status"] == "PINNED"
        assert document["available"] is None
        assert "pinned" in document["reason"]
        assert run.calls == []  # a pinned install is not even asked about


def _own_revision(home: Path, revision: str) -> None:
    """The state a finished update leaves behind: the revision the updater installed itself."""
    updates._write_json(updates.state_path(home), {"own_revision": revision, "failed": []})


def test_a_revision_the_updater_installed_itself_is_not_the_owners_pin(tmp_path: Path) -> None:
    """An installer records the revision its URL named, so a tag the program installed read back as the owner's pin."""
    home = tmp_path / "home"
    _own_revision(home, "v0.1.0")
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    document = updates.check(home, now=NOW, run=run, config={}, source=_pip_source(requested="v0.1.0"), version="0.1.0")
    assert document["status"] == "AVAILABLE"
    assert document["available"] == {"version": "0.2.0", "tag": "v0.2.0", "commit": C}
    assert document["own_revision"] == "v0.1.0"  # a check never forgets what it installed

    # A pin the owner made is not that revision, and stays a pin.
    owner = tmp_path / "owner"
    _own_revision(owner, A)
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    pinned = updates.check(owner, now=NOW, run=run, config={}, source=_pip_source(requested="v0.1.0"), version="0.1.0")
    assert pinned["status"] == "PINNED" and run.calls == []


@pytest.mark.usefixtures("older_installation")
def test_a_start_that_follows_its_release_channel_is_not_refused_as_pinned(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _own_revision(home, "v0.1.0")
    spawn = FakeSpawn(pid=os.getpid())
    document = updates.start_update(home, tmp_path / "db", now=NOW,
                                    run=answering(ls_remote((C, "refs/tags/v0.2.0"))), spawn=spawn,
                                    backup=_fake_backup([]), source=_pip_source(requested="v0.1.0"),
                                    env_python=sys.executable, which=_which)
    assert document["status"] == "STARTED", document.get("reason")
    assert spawn.calls and document["to"]["tag"] == "v0.2.0"


def test_the_check_records_the_branch_it_followed_so_the_url_keeps_it(tmp_path: Path) -> None:
    """No release tag: the check follows the remote's default branch, and the install names it instead of a commit."""
    home = tmp_path / "home"
    run = answering(ls_remote((C, "refs/heads/main")))
    document = updates.check(home, now=NOW, run=run, config={}, source=_pip_source(requested=None), version="0.1.0")
    assert document["status"] == "AVAILABLE" and document["branch"] == "main"
    steps = updates.install_steps(_pip_source(requested=None),
                                  {"version": None, "tag": None, "commit": C}, env_python="python",
                                  branch=document["branch"])
    assert steps[0]["command"][-1] == f"git+{REMOTE}@main"
    # A release tag is the channel when the origin has one: naming a branch there would install older code.
    tagged = updates.check(tmp_path / "tagged", now=NOW, run=answering(ls_remote((C, "refs/tags/v0.2.0"))),
                           config={}, source=_pip_source(requested=None), version="0.1.0")
    assert tagged["branch"] is None and tagged["available"]["tag"] == "v0.2.0"


def test_the_uv_command_upgrades_when_the_branch_is_only_known_from_the_check() -> None:
    """An install whose metadata names no revision is not pinned, so there is nothing to pin and nothing to force."""
    found = source(kind="uv", url=REMOTE, requested=None, commit=A)
    assert updates.install_steps(found, {"commit": C}, branch="main")[0]["command"] == [
        "uv", "tool", "upgrade", "agi-maestro", "--reinstall"]
    # A receipt an earlier rollback left pinned is moved by an explicit install, which names the branch again.
    pinned = source(kind="uv", url=REMOTE, requested=A, commit=A)
    command = updates.install_steps(pinned, {"commit": C}, branch="main")[0]["command"]
    assert command[:5] == ["uv", "tool", "install", "--force", "--python"]
    assert command[-1] == f"git+{REMOTE}@main"


def test_check_reports_an_install_with_no_origin(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={},
                             source=source(kind="unknown", reason="installed from an index."), version="0.1.0")
    assert document["status"] == "UNSUPPORTED"
    assert document["reason"] == "installed from an index."
    assert run.calls == []
    # An installation with no address at all is the same answer.
    empty = source(kind="pip", url=None, requested="main", commit=A, reason="")
    assert updates.check(tmp_path / "other", now=NOW, run=run, config={}, source=empty,
                         version="0.1.0")["status"] == "UNSUPPORTED"


def test_offline_is_an_error_that_keeps_what_it_knew(tmp_path: Path) -> None:
    home = tmp_path / "home"
    previous = {"available": {"version": "0.3.0", "tag": "v0.3.0", "commit": C}, "failed": [B],
                "last_result": {"status": "DONE", "id": "u0"}}
    updates._write_json(updates.state_path(home), previous)
    run = failing(128, "fatal: unable to access 'https://github.com/owner/repo.git/': Could not resolve host: "
                       "github.com")
    document = updates.check(home, now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "ERROR"
    assert document["offline"] is True
    assert document["available"] == previous["available"]      # nothing forgotten
    assert document["failed"] == [B] and document["last_result"] == previous["last_result"]
    assert "Could not resolve host" in document["reason"]


def test_a_timeout_counts_as_offline(tmp_path: Path) -> None:
    run = Recorder(lambda command, cwd: subprocess.TimeoutExpired(cmd=command, timeout=1))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "ERROR" and document["offline"] is True


def test_a_git_error_that_is_not_the_network_is_not_offline(tmp_path: Path) -> None:
    run = failing(128, "fatal: repository 'https://example.invalid/x.git/' not found")
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "ERROR" and document["offline"] is False
    assert "not found" in document["reason"]


def test_a_rolled_back_version_is_not_offered_again(tmp_path: Path) -> None:
    home = tmp_path / "home"
    updates._write_json(updates.state_path(home), {"failed": [C], "available": None, "last_result": None})
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    document = updates.check(home, now=NOW, run=run, config={}, source=_pip_source(), version="0.1.0")
    assert document["status"] == "UP_TO_DATE"
    assert document["available"] is None
    assert "rolled back" in document["reason"]


def test_mode_off_asks_nothing_and_writes_nothing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    document = updates.check(home, now=NOW, run=run, config={"update": {"mode": "off"}}, source=_pip_source(),
                             version="0.1.0")
    assert document["status"] == "OFF"
    assert run.calls == []
    assert not updates.state_path(home).exists()


def test_check_rejects_a_broken_update_table(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="update.mode"):
        updates.check(tmp_path / "home", now=NOW, run=answering(""), config={"update": {"mode": "maybe"}},
                      source=_pip_source(), version="0.1.0")


@needs_git
def test_a_checkout_asks_its_own_origin(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    run = answering(ls_remote((C, "refs/heads/main")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={},
                             source=_checkout_source(repo, commit=head), version="0.1.0")
    assert document["status"] == "AVAILABLE" and document["available"]["commit"] == C
    call = run.calls[0]
    assert call["command"] == ["git", "ls-remote", "--tags", "--heads", "origin"]
    assert call["cwd"] == str(repo)


# --- blockers -------------------------------------------------------------------------------------------------------

def _database(path: Path, *, running: int = 0, kinds: tuple[str, ...] = ()) -> Path:
    """A database with an ``engine_jobs`` table, and as many RUNNING jobs as the test asks for."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS engine_jobs (job_id TEXT, kind TEXT, state TEXT, started_at TEXT)")
        for index in range(running):
            kind = kinds[index] if index < len(kinds) else "audit"
            conn.execute("INSERT INTO engine_jobs VALUES (?, ?, 'RUNNING', '2026-12-23T10:00:00')",
                         (f"job-{index}", kind))
        conn.commit()
    finally:
        conn.close()
    return path


def _which(name: str) -> str | None:
    return rf"C:\tools\{name}.exe" if os.name == "nt" else f"/usr/bin/{name}"


def test_a_running_job_blocks_an_update(tmp_path: Path) -> None:
    db = _database(tmp_path / "database" / "agi-maestro.db", running=2, kinds=("audit", "fix"))
    answers = updates.blockers(tmp_path / "home", db, _pip_source(), which=_which, env_python=sys.executable)
    assert any("2 job(s) are running" in answer for answer in answers)
    assert any("audit job-0" in answer for answer in answers)


def test_a_held_lock_blocks_an_update(tmp_path: Path) -> None:
    home = tmp_path / "home"
    lock = updates.UpdateLock(home)
    assert lock.acquire() is True
    try:
        answers = updates.blockers(home, tmp_path / "none.db", _pip_source(), which=_which,
                                   env_python=sys.executable)
        assert "another update is running." in answers
        assert updates.lock_held(home) is True
    finally:
        lock.release()
    assert updates.lock_held(home) is False
    assert updates.release_lock(home) is True


def test_a_missing_installer_blocks_an_update(tmp_path: Path) -> None:
    for kind, expected in (("checkout", "git was not found"), ("uv", "uv was not found"),
                           ("pipx", "pipx was not found")):
        source_ = source(kind=kind, url=REMOTE, path=str(tmp_path), requested="main", commit=A)
        answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", source_, which=lambda name: None,
                                   env_python=sys.executable)
        assert any(expected in answer for answer in answers), answers


def test_a_missing_environment_python_blocks_a_pip_update(tmp_path: Path) -> None:
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _pip_source(), which=_which,
                               env_python=str(tmp_path / "gone" / "python"))
    assert any("pip cannot be run" in answer for answer in answers)


def test_nothing_blocks_a_clear_install(tmp_path: Path) -> None:
    db = _database(tmp_path / "database" / "agi-maestro.db", running=0)
    assert updates.blockers(tmp_path / "home", db, _pip_source(), which=_which,
                            env_python=sys.executable) == []
    # An unknown installation has nothing to update, and says so instead of starting.
    answers = updates.blockers(tmp_path / "home", db, source(kind="unknown"), which=_which,
                               env_python=sys.executable)
    assert answers == ["the installation names no origin, so there is nothing to update."]


def test_a_rolled_back_version_blocks_an_automatic_retry(tmp_path: Path) -> None:
    state = {"available": {"version": "0.2.0", "tag": "v0.2.0", "commit": C}, "failed": [C]}
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _pip_source(), state=state, which=_which,
                               env_python=sys.executable)
    assert any("rolled back" in answer for answer in answers)


@needs_git
def test_a_clean_checkout_is_not_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    _record_origin_head(repo)
    assert updates.blockers(tmp_path / "home", tmp_path / "none.db", _checkout_source(repo, commit=head)) == []


@needs_git
def test_a_checkout_with_local_changes_is_never_touched(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    (repo / "README.md").write_text("changed by hand\n", encoding="utf-8")
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _checkout_source(repo))
    assert any("uncommitted changes" in answer for answer in answers)


@needs_git
def test_a_checkout_on_another_branch_is_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    _record_origin_head(repo, "main")
    _git(repo, "checkout", "-q", "-b", "topic")
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _checkout_source(repo, branch="topic"))
    assert any("'topic'" in answer and "'main'" in answer for answer in answers)


@needs_git
def test_a_checkout_that_cannot_fast_forward_is_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    _git(repo, "checkout", "-q", "--orphan", "other")
    (repo / "other.txt").write_text("other\n", encoding="utf-8")
    _git(repo, "add", "other.txt")
    _git(repo, "commit", "-q", "-m", "an unrelated root")
    other = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    state = {"available": {"version": "1.0.0", "tag": "v1.0.0", "commit": other}}
    answers = updates.blockers(tmp_path / "home", tmp_path / "none.db", _checkout_source(repo), state=state)
    assert any("cannot fast-forward" in answer for answer in answers)


# --- the commands, per kind -----------------------------------------------------------------------------------------

def test_the_pip_command_keeps_the_branch_so_the_install_does_not_become_pinned() -> None:
    steps = updates.install_steps(_pip_source(), {"version": "0.2.0", "tag": "v0.2.0", "commit": C},
                                  env_python="python", branch="main")
    assert steps == [{"command": ["python", "-m", "pip", "install", "--upgrade", "git+https://github.com/owner/"
                                  "repo.git@main"], "cwd": None, "timeout": updates.INSTALL_TIMEOUT_SECONDS}]
    rollback = updates.rollback_steps(_pip_source(), A, env_python="python")
    assert rollback[0]["command"] == ["python", "-m", "pip", "install", "--force-reinstall", "--no-deps",
                                      f"git+{REMOTE}@{A}"]


def test_the_uv_command_upgrades_so_the_pin_does_not_stick() -> None:
    uv = source(kind="uv", url=REMOTE, requested="main", commit=A)
    assert updates.install_steps(uv, {"commit": C})[0]["command"] == [
        "uv", "tool", "upgrade", "agi-maestro", "--reinstall"]
    assert updates.rollback_steps(uv, A)[0]["command"][:6] == [
        "uv", "tool", "install", "--force", "--python", updates._python_series()]
    assert updates.rollback_steps(uv, A)[0]["command"][-1] == f"git+{REMOTE}@{A}"
    # A receipt that is already pinned (after an earlier rollback) can only be moved by an explicit install.
    pinned = source(kind="uv", url=REMOTE, requested=A, commit=A)
    assert updates.install_steps(pinned, {"commit": C})[0]["command"][:5] == [
        "uv", "tool", "install", "--force", "--python"]
    assert updates.install_steps(pinned, {"commit": C})[0]["command"][-1] == f"git+{REMOTE}@{C}"


def test_the_pipx_commands() -> None:
    pipx = source(kind="pipx", url=REMOTE, requested="main", commit=A)
    assert updates.install_steps(pipx, {"commit": C})[0]["command"] == ["pipx", "upgrade", "agi-maestro"]
    assert updates.rollback_steps(pipx, A)[0]["command"] == ["pipx", "install", "--force", f"git+{REMOTE}@{A}"]


def test_a_pinned_pipx_install_is_moved_by_an_explicit_install_of_the_branch() -> None:
    """platform-2: ``pipx upgrade`` reinstalls the stored requirements, so a pinned install could never move again."""
    pinned = source(kind="pipx", url=REMOTE, requested=A, commit=A)

    steps = updates.install_steps(pinned, {"commit": C}, branch="main")

    assert steps[0]["command"] == ["pipx", "install", "--force", f"git+{REMOTE}@main"]
    # The tag or the commit the check found is the revision when no branch is followed.
    assert updates.install_steps(pinned, {"tag": "v0.2.0"})[0]["command"][-1] == f"git+{REMOTE}@v0.2.0"
    assert updates.install_steps(pinned, {"commit": C})[0]["command"][-1] == f"git+{REMOTE}@{C}"


def test_the_checkout_commands_never_rewrite_a_branch() -> None:
    checkout = source(kind="checkout", url=REMOTE, path="/srv/checkout", branch="main", commit=A)
    steps = updates.install_steps(checkout, {"commit": B}, branch="main")
    assert [step["command"][:2] for step in steps] == [["git", "fetch"], ["git", "merge"]]
    assert all(step["cwd"] == "/srv/checkout" for step in steps)
    assert steps[1]["command"][-1] == B
    rollback = updates.rollback_steps(checkout, A)
    assert rollback[0]["command"] == ["git", "reset", "--keep", A]
    assert "--hard" not in rollback[0]["command"]


def test_a_rollback_needs_the_commit_it_puts_back() -> None:
    with pytest.raises(updates.UpdateConfigError, match="cannot be rolled back"):
        updates.rollback_steps(_pip_source(), None)


def test_the_verify_and_start_commands() -> None:
    verify = updates.verify_steps(env_python="python")
    assert [step["command"] for step in verify] == [
        ["python", "-P", "-m", "agi_maestro", "--help"],
        ["python", "-P", "-c", "import agi_maestro"],
        ["python", "-P", "-m", "agi_maestro", "integrity-check"],
    ]
    start = updates.start_step(env_python="python")
    assert start["command"] == ["python", "-P", "-m", "agi_maestro", "engine", "start"]
    assert start["timeout"] == updates.START_TIMEOUT_SECONDS


# --- start_update ---------------------------------------------------------------------------------------------------

class FakeSpawn:
    """The ``spawn`` seam: records the command and answers a pid, or raises what it was given."""

    def __init__(self, pid: int = 4242, raises: BaseException | None = None) -> None:
        self.pid = pid
        self.raises = raises
        self.calls: list[dict[str, Any]] = []

    def __call__(self, command: list[str], *, env: dict[str, str], stdout: Any, log_path: Path | None = None,
                 app_home: Path | None = None) -> Any:
        self.calls.append({"command": list(command), "log_path": log_path, "app_home": app_home,
                           "env": dict(env)})
        if self.raises is not None:
            raise self.raises
        return SimpleNamespace(pid=self.pid)


def _fake_backup(calls: list[tuple[Path, Path]], *, verified: bool = True) -> updates.Backup:
    """A backup seam that writes a file the way the real one does, without a database."""

    def backup(db_path: Path, home: Path) -> dict[str, Any]:
        calls.append((db_path, home))
        if not verified:
            return {"path": None, "verified": False, "reason": "the copy did not pass its integrity check."}
        target = Path(home) / "backups" / "update" / "copy.db"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"backup")
        return {"path": str(target), "verified": True, "reason": None}

    return backup


@pytest.mark.usefixtures("older_installation")
def test_start_update_writes_a_plan_and_starts_the_helper(tmp_path: Path) -> None:
    home = tmp_path / "home"
    db = tmp_path / "database" / "agi-maestro.db"
    run = answering(ls_remote((C, "refs/tags/v0.2.0")))
    spawn = FakeSpawn(pid=os.getpid())  # the test process stands in for the helper
    backups: list[tuple[Path, Path]] = []
    document = updates.start_update(home, db, now=NOW, run=run, spawn=spawn, backup=_fake_backup(backups),
                                    source=_pip_source(), env_python=sys.executable, which=_which)
    assert document["status"] == "STARTED"
    assert document["from"] == {"version": updates.installed_version(), "commit": A}
    assert document["to"] == {"version": "0.2.0", "tag": "v0.2.0", "commit": C}
    update_id = document["id"]
    plan = json.loads(updates.plan_path(home, update_id).read_text(encoding="utf-8"))
    assert plan["id"] == update_id and plan["db"] == str(db)
    assert plan["install"][0]["command"][-1].endswith("@main")
    assert plan["rollback"][0]["command"][-1] == f"git+{REMOTE}@{A}"
    assert plan["start"]["command"] == [sys.executable, "-P", "-m", "agi_maestro", "engine", "start"]
    assert plan["verify"] and plan["engine_running_before"] is False and plan["engine_pid"] is None
    assert plan["backup"]["verified"] is True
    assert set(plan["env"]) <= {"AGI_MAESTRO_HOME", "AGI_MAESTRO_DB", "AGI_MAESTRO_CONFIG", "PYTHONPATH"}
    assert "sekret" not in json.dumps(plan)  # a plan file holds no credential
    # The helper is a copy beside the plan, run by the base interpreter in isolated mode.
    copied = updates.helper_copy_path(home, update_id)
    assert copied.is_file() and copied.read_text(encoding="utf-8") == paths.bundled(
        "update_helper.py").read_text(encoding="utf-8")
    call = spawn.calls[0]["command"]
    assert Path(call[0]).is_file()          # the base interpreter, outside the environment
    assert call[1] == "-I"                  # isolated: no user site, no PYTHONPATH of the old environment
    assert call[2] == str(copied)
    assert call[3] == str(updates.plan_path(home, update_id))
    state = json.loads(updates.state_path(home).read_text(encoding="utf-8"))
    assert state["pending"]["id"] == update_id and state["pending"]["helper_pid"] == os.getpid()
    assert updates.lock_held(home) is False  # the starter gave the lock back after the spawn


@pytest.mark.usefixtures("older_installation")
def test_start_update_refuses_when_the_backup_is_not_verified(tmp_path: Path) -> None:
    home = tmp_path / "home"
    spawn = FakeSpawn()
    document = updates.start_update(home, tmp_path / "db", now=NOW, run=answering(ls_remote((C, "refs/tags/v0.2.0"))),
                                    spawn=spawn, backup=_fake_backup([], verified=False), source=_pip_source(),
                                    env_python=sys.executable, which=_which)
    assert document["status"] == "BLOCKED"
    assert "integrity check" in document["reason"]
    assert spawn.calls == []
    assert not updates.update_dir(home).exists() or not any(updates.update_dir(home).iterdir())
    assert updates.lock_held(home) is False


@pytest.mark.usefixtures("older_installation")
def test_start_update_refuses_while_another_update_runs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    lock = updates.UpdateLock(home)
    assert lock.acquire() is True
    try:
        document = updates.start_update(home, tmp_path / "db", now=NOW,
                                        run=answering(ls_remote((C, "refs/tags/v0.2.0"))), spawn=FakeSpawn(),
                                        backup=_fake_backup([]), source=_pip_source(), env_python=sys.executable,
                                        which=_which)
    finally:
        lock.release()
    assert document["status"] == "BLOCKED"
    assert "another update is running." in document["blockers"]


def test_start_update_has_nothing_to_do_when_up_to_date(tmp_path: Path) -> None:
    home = tmp_path / "home"
    # The branch is at the installed commit and no release tag exists: there is nothing to install.
    document = updates.start_update(home, tmp_path / "db", now=NOW,
                                    run=answering(ls_remote((A, "refs/heads/main"))), spawn=FakeSpawn(),
                                    backup=_fake_backup([]), source=_pip_source(), env_python=sys.executable,
                                    which=_which)
    assert document["status"] == "NOTHING_TO_DO"
    assert "no newer version" in document["reason"]
    assert not updates.plan_path(home, "u1").exists()


def test_start_update_refuses_a_pinned_install(tmp_path: Path) -> None:
    document = updates.start_update(tmp_path / "home", tmp_path / "db", now=NOW,
                                    run=answering(ls_remote((C, "refs/tags/v0.2.0"))), spawn=FakeSpawn(),
                                    backup=_fake_backup([]), source=_pip_source(requested="v0.1.0"),
                                    env_python=sys.executable, which=_which)
    assert document["status"] == "NOTHING_TO_DO"
    assert "pinned" in document["reason"]


def test_start_update_refuses_offline(tmp_path: Path) -> None:
    document = updates.start_update(tmp_path / "home", tmp_path / "db", now=NOW,
                                    run=failing(128, "Could not resolve host: github.com"), spawn=FakeSpawn(),
                                    backup=_fake_backup([]), source=_pip_source(), env_python=sys.executable,
                                    which=_which)
    assert document["status"] == "BLOCKED" and "resolve host" in document["reason"]


@pytest.mark.usefixtures("older_installation")
def test_a_helper_that_cannot_be_started_leaves_no_pending_update(tmp_path: Path) -> None:
    home = tmp_path / "home"
    document = updates.start_update(home, tmp_path / "db", now=NOW, run=answering(ls_remote((C, "refs/tags/v0.2.0"))),
                                    spawn=FakeSpawn(raises=OSError("no space left on device")),
                                    backup=_fake_backup([]), source=_pip_source(), env_python=sys.executable,
                                    which=_which)
    assert document["status"] == "BLOCKED"
    assert "no space left" in document["reason"]
    state = json.loads(updates.state_path(home).read_text(encoding="utf-8"))
    assert state["pending"] is None
    assert updates.lock_held(home) is False


# --- the helper -----------------------------------------------------------------------------------------------------

@pytest.fixture()
def plan(tmp_path: Path) -> dict[str, Any]:
    """A plan document in a throw-away data directory, the way ``start_update`` writes one."""
    home = tmp_path / "home"
    (home / "update").mkdir(parents=True)
    (home / "locks").mkdir(parents=True)
    return {
        "id": "u1",
        "home": str(home),
        "db": str(home / "database" / "agi-maestro.db"),
        "from": {"version": "0.1.0", "commit": A},
        "to": {"version": "0.2.0", "tag": "v0.2.0", "commit": B},
        "install": [{"command": ["installer", "install"], "cwd": None, "timeout": 30}],
        "rollback": [{"command": ["installer", "restore"], "cwd": None, "timeout": 30}],
        "verify": [{"command": ["checker", "--help"], "cwd": None, "timeout": 30}],
        "start": {"command": ["engine", "start"], "cwd": None, "timeout": 30},
        "engine_running_before": True,
        "engine_pid": 111,
        "backup": {"path": str(home / "backups" / "update" / "copy.db"), "verified": True},
        "schema_version": 53,
        "env": {"AGI_MAESTRO_HOME": str(home)},
        "log_path": str(home / "update" / "update-u1.log"),
        "result_path": str(home / "update" / "result-u1.json"),
        "stop_file": str(home / "engine.stop"),
        "engine_state": str(home / "engine.json"),
        "python": {"env": "python", "base": "python"},
        "timeouts": {"stop": 5, "start": 5, "install": 30, "rollback": 30, "verify": 30},
    }


class World:
    """Everything the helper can see: the Engine's file, its pids, the commands' exit codes and the start."""

    def __init__(self, plan: dict[str, Any], clock: FakeClock) -> None:
        self.plan = plan
        self.clock = clock
        self.alive = {111}
        self.runs: list[dict[str, Any]] = []
        self.started: list[list[str]] = []
        self.codes: dict[tuple[str, ...], int] = {}
        self.stop_works = True
        self.forward_start_works = True
        self.rollback_start_works = True
        self.install_ok = False
        self.forward_started = False
        self._stopped = False

    def engine_file(self, pid: int, version: str) -> None:
        Path(self.plan["engine_state"]).write_text(json.dumps({"pid": pid, "version": version}),
                                                   encoding="utf-8")

    def engine(self) -> dict[str, Any]:
        try:
            return json.loads(Path(self.plan["engine_state"]).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def is_alive(self, pid: int) -> bool:
        return pid in self.alive

    def sleep(self, seconds: float) -> None:
        self.clock.sleep(seconds)
        if not self.stop_works or self._stopped:
            return
        if Path(self.plan["stop_file"]).exists():
            self.alive.discard(111)
            Path(self.plan["engine_state"]).unlink(missing_ok=True)
            self._stopped = True

    def run(self, command: list[str], *, cwd: Any = None, timeout: Any = None, env: Any = None) -> Any:
        self.runs.append({"command": list(command), "cwd": cwd, "timeout": timeout})
        code = self.codes.get(tuple(command), 0)
        if list(command)[:2] == ["installer", "install"] and code == 0:
            self.install_ok = True  # the failure after this point is the start's, not the install's
        return completed(code, "done" if code == 0 else "it broke")

    def popen(self, command: list[str], *, cwd: Any = None, env: Any = None, stdout: Any = None) -> Any:
        """Start an Engine: the new build after a successful install, the old one after a rollback."""
        self.started.append(list(command))
        if self.install_ok and not self.forward_started:
            self.forward_started = True
            if self.forward_start_works:
                self.alive.add(222)
                self.engine_file(222, "0.2.0")
        elif self.rollback_start_works:
            self.alive.add(333)
            self.engine_file(333, "0.1.0")
        return SimpleNamespace(pid=len(self.started))

    def helper(self, **overrides: Any) -> update_helper.UpdateHelper:
        options = {"run": self.run, "popen": self.popen, "sleep": self.sleep, "now": self.clock,
                   "alive": self.is_alive}
        options.update(overrides)
        return update_helper.UpdateHelper(self.plan, **options)


def _write_db(path: Path, version: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(f"PRAGMA user_version={int(version)}")
        conn.execute("CREATE TABLE IF NOT EXISTS t (x INTEGER)")
        conn.commit()
    finally:
        conn.close()


def _db_version(path: Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def test_the_helper_stops_installs_starts_and_reports_done(plan: dict[str, Any], clock: FakeClock) -> None:
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    result = world.helper().execute()
    assert result["status"] == "DONE"
    assert result["install_began"] is True and result["finished_at"]
    assert [step["offset"] for step in result["steps"]] == ["install"]
    assert [step["returncode"] for step in result["steps"]] == [0]
    assert Path(plan["stop_file"]).exists()                  # the Engine was asked to stop
    assert world.engine() == {"pid": 222, "version": "0.2.0"}  # the new one answered
    assert world.started == [plan["start"]["command"]]
    written = json.loads(Path(plan["result_path"]).read_text(encoding="utf-8"))
    assert written["status"] == "DONE"
    log = Path(plan["log_path"]).read_text(encoding="utf-8")
    assert "asked the Engine to stop" in log and "install: done" in log and "DONE" in log


@pytest.mark.parametrize("engine_runs", [True, False])
@pytest.mark.parametrize("closes", [True, False])
def test_the_helper_closes_the_icon_before_it_replaces_the_files_it_runs_from(
    plan: dict[str, Any], clock: FakeClock, closes: bool, engine_runs: bool
) -> None:
    """Windows does not let a running program be replaced. An icon that stays open never stops the update."""
    world = World(plan, clock)
    if engine_runs:
        world.engine_file(111, "0.1.0")
    plan["engine_running_before"] = engine_runs
    plan["icon"] = {"command": ["show", "icon"], "cwd": None, "timeout": 30}
    home = Path(plan["home"])
    (home / "tray.json").write_text(json.dumps({"pid": 777}), encoding="utf-8")
    icon = open(home / "locks" / "tray.lock", "a+b")  # what an icon holds for as long as it lives
    assert update_helper._lock_handle(icon)
    open_at_install: list[bool] = []

    def sleep(seconds: float) -> None:
        world.sleep(seconds)
        request = home / "tray.stop"
        if closes and request.exists() and not icon.closed:
            assert request.read_text(encoding="utf-8") == "777"
            icon.close()

    def run(command: list[str], **kwargs: Any) -> Any:
        open_at_install.append(not icon.closed)
        return world.run(command, **kwargs)

    try:
        result = world.helper(sleep=sleep, run=run).execute()
    finally:
        icon.close()

    assert result["status"] == "DONE" and open_at_install[0] is not closes
    assert not (home / "tray.stop").exists()
    # The new Engine brings its own icon. Where none runs, the one that was closed is shown again.
    assert (["show", "icon"] in world.started) is (closes and not engine_runs)
    assert ("the icon is closed" if closes else "the icon is still open") in Path(plan["log_path"]).read_text("utf-8")


def test_the_helper_changes_nothing_when_the_engine_does_not_stop(plan: dict[str, Any],
                                                                 clock: FakeClock) -> None:
    world = World(plan, clock)
    world.stop_works = False
    world.engine_file(111, "0.1.0")
    result = world.helper().execute()
    assert result["status"] == "FAILED"
    assert "did not stop" in result["reason"]
    assert world.runs == [] and world.started == []
    assert world.engine() == {"pid": 111, "version": "0.1.0"}   # the Engine was not killed, only asked
    assert result["install_began"] is False
    assert not Path(plan["stop_file"]).exists()   # and the request is withdrawn: nothing stops it later


def test_the_helper_rolls_back_a_failed_install(plan: dict[str, Any], clock: FakeClock) -> None:
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.codes = {("installer", "install"): 1}
    result = world.helper().execute()
    assert result["status"] == "ROLLED_BACK"
    assert "install failed" in result["reason"]
    assert [step["offset"] for step in result["steps"]] == ["install", "rollback"]
    assert result["rollback"]["ok"] is True
    assert world.engine() == {"pid": 333, "version": "0.1.0"}   # the old Engine answers again
    assert world.started == [plan["start"]["command"]]          # the rollback is what starts it again


def test_the_helper_leaves_a_stopped_engine_stopped(plan: dict[str, Any], clock: FakeClock) -> None:
    plan["engine_running_before"] = False
    plan["engine_pid"] = None
    world = World(plan, clock)
    result = world.helper().execute()
    assert result["status"] == "DONE"
    assert [step["offset"] for step in result["steps"]] == ["install", "verify"]
    assert world.started == []                                  # nothing that was not running is left running
    assert not Path(plan["stop_file"]).exists()


def test_a_new_version_that_cannot_even_start_is_not_waited_for(plan: dict[str, Any], clock: FakeClock) -> None:
    """A real run with broken code: the start command failed at once, and the owner had no Engine for two minutes."""
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.forward_start_works = False
    original = world.popen

    def popen(command: list[str], **kwargs: Any) -> Any:
        process = original(command, **kwargs)
        forward = len(world.started) == 1
        process.poll = lambda: 1 if forward else 0
        return process

    began = clock()
    result = world.helper(popen=popen).execute()
    assert result["status"] == "ROLLED_BACK"
    assert "its start command ended with exit 1" in result["reason"]
    assert (clock() - began).total_seconds() < 60


def test_a_failed_check_rolls_back_without_starting_anything(plan: dict[str, Any], clock: FakeClock) -> None:
    plan["engine_running_before"] = False
    world = World(plan, clock)
    world.codes = {("checker", "--help"): 1}
    result = world.helper().execute()
    assert result["status"] == "ROLLED_BACK"
    assert "verify failed" in result["reason"]
    assert world.started == []
    assert [step["offset"] for step in result["steps"]] == ["install", "verify", "rollback"]


def test_the_helper_reports_a_new_engine_that_never_answers(plan: dict[str, Any], clock: FakeClock) -> None:
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.forward_start_works = False          # the new build starts and dies
    result = world.helper().execute()
    assert result["status"] == "ROLLED_BACK"
    assert "did not answer" in result["reason"]
    assert world.engine() == {"pid": 333, "version": "0.1.0"}


def test_a_rollback_that_fails_is_reported_as_a_failure(plan: dict[str, Any], clock: FakeClock) -> None:
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.codes = {("installer", "install"): 1, ("installer", "restore"): 1}
    result = world.helper().execute()
    assert result["status"] == "FAILED"
    assert result["rollback"]["ok"] is False
    assert "did not finish" in result["reason"]


def test_a_rollback_restores_the_database_when_the_schema_changed(plan: dict[str, Any],
                                                                  clock: FakeClock) -> None:
    database = Path(plan["db"])
    backup = Path(plan["backup"]["path"])
    _write_db(database, 54)
    _write_db(backup, 53)
    Path(f"{database}-wal").write_bytes(b"wal")
    Path(f"{database}-shm").write_bytes(b"shm")
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.codes = {("installer", "install"): 1}
    result = world.helper().execute()
    assert result["status"] == "ROLLED_BACK"
    restored = result["rollback"]["database"]
    assert restored["restored"] is True and restored["schema_after"] == 54 and restored["schema_before"] == 53
    assert _db_version(database) == 53                      # the backup is back
    assert _db_version(Path(restored["newer"])) == 54       # the newer file is kept beside it
    assert not Path(f"{database}-wal").exists() and not Path(f"{database}-shm").exists()


def test_a_rollback_keeps_the_database_when_the_schema_did_not_change(plan: dict[str, Any],
                                                                      clock: FakeClock) -> None:
    database = Path(plan["db"])
    backup = Path(plan["backup"]["path"])
    _write_db(database, 53)
    _write_db(backup, 53)
    Path(f"{database}-wal").write_bytes(b"wal")
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    world.codes = {("installer", "install"): 1}
    result = world.helper().execute()
    assert result["status"] == "ROLLED_BACK"
    assert result["rollback"]["database"]["restored"] is False
    assert "schema did not change" in result["rollback"]["database"]["reason"]
    assert Path(f"{database}-wal").exists()                 # untouched
    assert list(database.parent.glob("*.newer-*")) == []


def test_the_helper_does_not_start_when_another_update_holds_the_lock(plan: dict[str, Any],
                                                                      clock: FakeClock) -> None:
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")
    lock = updates.UpdateLock(plan["home"])
    assert lock.acquire() is True
    try:
        result = world.helper(lock_wait=0.0).execute()
    finally:
        lock.release()
    assert result["status"] == "FAILED"
    assert "holds the lock" in result["reason"]
    assert world.runs == [] and world.started == []


def test_the_helper_writes_each_step_to_its_result_file(plan: dict[str, Any], clock: FakeClock) -> None:
    seen: list[str] = []
    world = World(plan, clock)
    world.engine_file(111, "0.1.0")

    inner = world.run

    def run(command: list[str], *, cwd: Any = None, timeout: Any = None, env: Any = None) -> Any:
        seen.append(json.loads(Path(plan["result_path"]).read_text(encoding="utf-8"))["status"])
        return inner(command, cwd=cwd, timeout=timeout, env=env)

    world.run = run  # type: ignore[assignment]
    result = world.helper().execute()
    assert result["status"] == "DONE"
    assert seen == ["RUNNING"]      # the progress is on disk while the install runs
    assert json.loads(Path(plan["result_path"]).read_text(encoding="utf-8"))["status"] == "DONE"


# --- finish_update --------------------------------------------------------------------------------------------------

def _pending(home: Path, *, started_at: datetime = NOW, helper_pid: int = 999999) -> None:
    """The state a running update leaves behind."""
    updates._write_json(updates.state_path(home), {
        "checked_at": "2026-12-23T12:00:00+00:00",
        "available": {"version": "0.2.0", "tag": "v0.2.0", "commit": B},
        "failed": [],
        "last_result": None,
        "pending": {
            "id": "u1",
            "started_at": updates._iso(started_at),
            "helper_pid": helper_pid,
            "log_path": str(updates.helper_log_path(home, "u1")),
            "result_path": str(updates.result_path(home, "u1")),
            "from": {"version": "0.1.0", "commit": A},
            "to": {"version": "0.2.0", "tag": "v0.2.0", "commit": B},
        },
    })


def test_finish_update_reads_a_successful_result_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _pending(home)
    updates._write_json(updates.result_path(home, "u1"), {"id": "u1", "status": "DONE", "reason": "",
                                                          "install_began": True})
    document = updates.finish_update(home, now=NOW)
    assert document is not None
    assert document["status"] == "DONE"
    assert document["lock_released"] is True
    assert "installed and running" in document["text"]
    state = json.loads(updates.state_path(home).read_text(encoding="utf-8"))
    assert state["pending"] is None
    assert state["last_result"]["status"] == "DONE" and state["last_result"]["id"] == "u1"
    assert state["failed"] == []
    assert updates.finish_update(home, now=NOW) is None       # the owner is told once


def test_finish_update_remembers_a_rolled_back_commit(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _pending(home)
    updates._write_json(updates.result_path(home, "u1"), {"id": "u1", "status": "ROLLED_BACK",
                                                          "reason": "the new Engine did not answer",
                                                          "install_began": True})
    document = updates.finish_update(home, now=NOW)
    assert document is not None and document["status"] == "ROLLED_BACK"
    state = json.loads(updates.state_path(home).read_text(encoding="utf-8"))
    assert state["failed"] == [B]
    assert "did not answer" in state["last_result"]["reason"]


def test_a_download_that_never_reached_the_origin_does_not_ban_the_version(tmp_path: Path) -> None:
    """One evening without a network would otherwise have refused that version for good."""
    home = tmp_path / "home"
    _pending(home)
    updates._write_json(updates.result_path(home, "u1"), {
        "id": "u1", "status": "ROLLED_BACK", "install_began": True,
        "reason": "install failed (git exited 128): fatal: unable to access 'https://example.invalid/': timed out"})
    document = updates.finish_update(home, now=NOW)
    assert document is not None and document["status"] == "ROLLED_BACK"
    assert json.loads(updates.state_path(home).read_text(encoding="utf-8"))["failed"] == []


def test_the_helper_reads_a_message_in_the_systems_own_code_page(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_helper.locale, "getencoding", lambda: "cp1254")
    assert update_helper._decoded("güvenilmeyen".encode("cp1254")) == "güvenilmeyen"
    assert update_helper._decoded("güvenilmeyen".encode("utf-8")) == "güvenilmeyen"
    assert update_helper._decoded(None) == ""


def test_a_dead_helper_is_a_failure(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _pending(home, started_at=NOW - timedelta(minutes=20))
    document = updates.finish_update(home, now=NOW)
    assert document is not None
    assert document["status"] == "FAILED"
    assert "without a result" in document["reason"]
    state = json.loads(updates.state_path(home).read_text(encoding="utf-8"))
    assert state["pending"] is None and state["failed"] == [B]
    assert updates.lock_held(home) is False


def test_a_helper_that_is_still_working_is_not_finished(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _pending(home, helper_pid=os.getpid())          # this process stands in for the working helper
    updates._write_json(updates.result_path(home, "u1"), {"id": "u1", "status": "RUNNING", "steps": []})
    assert updates.finish_update(home, now=NOW) is None
    assert json.loads(updates.state_path(home).read_text(encoding="utf-8"))["pending"] is not None


def test_a_helper_that_has_been_silent_for_fifteen_minutes_is_a_failure(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _pending(home, helper_pid=os.getpid(), started_at=NOW - timedelta(minutes=16))
    updates._write_json(updates.result_path(home, "u1"), {"id": "u1", "status": "RUNNING", "steps": []})
    document = updates.finish_update(home, now=NOW)
    assert document is not None and document["status"] == "FAILED"


def test_finish_update_records_the_revision_it_installed_itself(tmp_path: Path) -> None:
    """The state keeps its own revision: a tag it installed, and the commit a rollback put back."""
    home = tmp_path / "home"
    _pending(home)
    updates._write_json(updates.result_path(home, "u1"), {"id": "u1", "status": "DONE", "reason": "",
                                                          "install_began": True})
    assert updates.finish_update(home, now=NOW) is not None
    assert json.loads(updates.state_path(home).read_text(encoding="utf-8"))["own_revision"] == "v0.2.0"

    rolled = tmp_path / "rolled"
    _pending(rolled)
    updates._write_json(updates.result_path(rolled, "u1"), {"id": "u1", "status": "ROLLED_BACK",
                                                            "reason": "the new Engine did not answer",
                                                            "install_began": True})
    assert updates.finish_update(rolled, now=NOW) is not None
    assert json.loads(updates.state_path(rolled).read_text(encoding="utf-8"))["own_revision"] == A


def test_finish_update_with_nothing_pending(tmp_path: Path) -> None:
    assert updates.finish_update(tmp_path / "home", now=NOW) is None


@needs_git
def test_a_checkout_whose_origin_is_a_folder_on_this_machine_is_still_asked(tmp_path: Path) -> None:
    """A bare repository used as a mirror is an origin like any other: ``git ls-remote`` asks it directly."""
    remote = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True, capture_output=True)
    repo = _make_repo(tmp_path, origin=str(remote))
    _git(repo, "tag", "v0.3.0")
    _git(repo, "push", "-q", "origin", "v0.3.0")
    found = updates.install_source(package_root=repo, prefix=tmp_path / "env", direct_url=None)
    assert found.kind == "checkout" and found.remote is True
    document = updates.check(tmp_path / "home", now=NOW, source=found, version="0.2.0")
    assert document["status"] == "AVAILABLE", document["reason"]
    assert document["available"]["tag"] == "v0.3.0"


# --- a few more answers the origin can give -------------------------------------------------------------------------

def test_check_reports_an_origin_with_nothing_to_follow(tmp_path: Path) -> None:
    run = answering("")  # no tag and no branch at all
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(requested=None),
                             version="0.1.0")
    assert document["status"] == "ERROR"
    assert "neither a release tag nor a branch" in document["reason"]


def test_check_reports_a_branch_the_origin_no_longer_has(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/heads/one"), (D, "refs/heads/two")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(requested="gone"),
                             version="0.1.0")
    assert document["status"] == "ERROR"
    assert "no longer has the branch 'gone'" in document["reason"]


def test_a_final_release_is_newer_than_its_pre_release(tmp_path: Path) -> None:
    run = answering(ls_remote((C, "refs/tags/v0.2.0rc1"), (D, "refs/tags/v0.2.0")))
    document = updates.check(tmp_path / "home", now=NOW, run=run, config={}, source=_pip_source(),
                             version="0.2.0rc1")
    assert document["status"] == "AVAILABLE"
    assert document["available"] == {"version": "0.2.0", "tag": "v0.2.0", "commit": D}


def test_an_unknown_installation_says_why(tmp_path: Path) -> None:
    found = updates.install_source(package_root=tmp_path / "pkg", prefix=tmp_path / "env", direct_url=None)
    document = updates.check(tmp_path / "home", now=NOW, run=answering(""), config={}, source=found,
                             version="0.1.0")
    assert document["status"] == "UNSUPPORTED"
    assert document["reason"] == found.reason


@needs_git
def test_start_update_of_a_checkout_fetches_and_fast_forwards(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, origin=REMOTE)
    head = _git(repo, "rev-parse", "HEAD")
    home = tmp_path / "home"
    document = updates.start_update(home, tmp_path / "db", now=NOW,
                                    run=git_aware((C, "refs/heads/main")), spawn=FakeSpawn(),
                                    backup=_fake_backup([]), source=_checkout_source(repo, commit=head),
                                    env_python=sys.executable, base_python=sys.executable)
    assert document["status"] == "STARTED"
    plan = json.loads(updates.plan_path(home, document["id"]).read_text(encoding="utf-8"))
    assert [step["command"][:2] for step in plan["install"]] == [["git", "fetch"], ["git", "merge"]]
    assert all(step["cwd"] == str(repo) for step in plan["install"])
    assert plan["install"][1]["command"][-1] == C
    assert plan["rollback"][0]["command"] == ["git", "reset", "--keep", head]
    assert "--hard" not in plan["rollback"][0]["command"]


def test_the_helper_script_runs_standalone_in_isolated_mode(tmp_path: Path) -> None:
    """The copy the helper runs is a script of its own: ``-I`` gives it no PYTHONPATH, and it still works."""
    home = tmp_path / "home"
    (home / "update").mkdir(parents=True)
    okay = [sys.executable, "-c", "print('ok')"]
    plan = {
        "id": "standalone",
        "home": str(home),
        "db": str(home / "database" / "agi-maestro.db"),
        "from": {"version": "0.1.0", "commit": A},
        "to": {"version": "0.2.0", "tag": "v0.2.0", "commit": B},
        "install": [{"command": okay, "cwd": None, "timeout": 60}],
        "rollback": [{"command": okay, "cwd": None, "timeout": 60}],
        "verify": [{"command": okay, "cwd": None, "timeout": 60}],
        "start": {"command": okay, "cwd": None, "timeout": 60},
        "engine_running_before": False,
        "engine_pid": None,
        "backup": {"path": None, "verified": False},
        "schema_version": None,
        "env": {"AGI_MAESTRO_HOME": str(home)},
        "log_path": str(home / "update" / "update-standalone.log"),
        "result_path": str(home / "update" / "result-standalone.json"),
        "stop_file": str(home / "engine.stop"),
        "engine_state": str(home / "engine.json"),
        "python": {"env": sys.executable, "base": sys.executable},
        "timeouts": {"stop": 10, "start": 10, "install": 60, "rollback": 60, "verify": 60},
    }
    plan_file = home / "update" / "plan-standalone.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    completed = subprocess.run([sys.executable, "-I", str(paths.bundled("update_helper.py")), str(plan_file)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert completed.returncode == 0, completed.stderr
    result = json.loads((home / "update" / "result-standalone.json").read_text(encoding="utf-8"))
    assert result["status"] == "DONE"
    assert result["steps"] and all(step["returncode"] == 0 for step in result["steps"])
    assert not Path(plan["stop_file"]).exists()   # no Engine was running, so none was asked to stop


def test_the_helper_needs_a_plan(tmp_path: Path) -> None:
    assert update_helper.main([]) == 2
    assert update_helper.main([str(tmp_path / "missing.json")]) == 2


# --- the shape of the module ----------------------------------------------------------------------------------------

def test_the_helper_is_a_standard_library_script_that_never_imports_the_package() -> None:
    text = paths.bundled("update_helper.py").read_text(encoding="utf-8")
    assert "import agi_maestro" not in text and "from agi_maestro" not in text
    tree = ast.parse(text)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    assert modules <= set(sys.stdlib_module_names), modules
    assert "sqlite3" in modules  # the schema check reads the database without the package


def test_the_update_files_live_under_the_data_directory(tmp_path: Path) -> None:
    home = tmp_path / "home"
    assert updates.update_dir(home) == home / "update"
    assert updates.state_path(home) == home / "update-state.json"
    assert updates.lock_path(home) == home / "locks" / "update.lock"
    assert updates.plan_path(home, "u1").name == "plan-u1.json"
    assert updates.result_path(home, "u1").name == "result-u1.json"
    assert updates.helper_copy_path(home, "u1").name == "helper-u1.py"
    assert updates.helper_log_path(home, "u1").name == "update-u1.log"
    assert updates.update_dir(home).parent == home


def test_a_plan_step_is_a_command_list_and_never_a_shell(tmp_path: Path) -> None:
    for kind in ("pip", "uv", "pipx"):
        found = source(kind=kind, url=REMOTE, requested="main", commit=A)
        for step in updates.install_steps(found, {"commit": B}, env_python="python") + updates.rollback_steps(
                found, A, env_python="python"):
            assert set(step) == {"command", "cwd", "timeout"}
            assert all(isinstance(part, str) for part in step["command"])
            assert len(step["command"]) >= 2  # an argument list, never one shell line


def test_the_environment_python_of_either_layout_is_used_as_it_is(tmp_path: Path) -> None:
    for relative in (("venv", "Scripts", "python.exe"), ("venv", "bin", "python")):
        python = str(tmp_path.joinpath(*relative))
        command = updates.install_steps(_pip_source(), {"commit": B}, env_python=python, branch="main")[0]["command"]
        assert command[0] == python
        assert updates.rollback_steps(_pip_source(), A, env_python=python)[0]["command"][0] == python


def test_only_the_three_child_variables_are_written_to_a_plan(tmp_path: Path) -> None:
    env = updates._child_environment(tmp_path / "home", tmp_path / "database" / "agi-maestro.db")
    assert env["AGI_MAESTRO_HOME"] == str(tmp_path / "home")
    assert env["AGI_MAESTRO_DB"] == str(tmp_path / "database" / "agi-maestro.db")  # it lies outside the data directory
    home = tmp_path / "home"
    inside = updates._child_environment(home, paths.database_path(home, env={}))
    assert "AGI_MAESTRO_DB" not in inside  # it follows from the data directory (ADR 0026 §1)
    assert set(env) <= {"AGI_MAESTRO_HOME", "AGI_MAESTRO_DB", "AGI_MAESTRO_CONFIG", "PYTHONPATH"}


def test_the_base_interpreter_exists_outside_the_environment() -> None:
    base = updates._base_interpreter()
    assert Path(base).is_file()


def test_the_summary_is_what_a_card_shows(tmp_path: Path) -> None:
    document = updates.check(tmp_path / "home", now=NOW, run=answering(ls_remote((C, "refs/tags/v0.2.0"))),
                             config={}, source=_pip_source(), version="0.1.0")
    shown = updates.summary(document)
    assert shown["status"] == "AVAILABLE"
    assert shown["kind"] == "pip" and shown["origin"] == REMOTE
    assert shown["installed_commit"] == A[:12] and shown["available_commit"] == C[:12]
    assert shown["available_tag"] == "v0.2.0" and shown["pending"] is None and shown["last_result"] is None


def test_the_lock_probe_does_not_hold_anything(tmp_path: Path) -> None:
    home = tmp_path / "home"
    assert updates.lock_held(home) is False
    assert updates.lock_held(home) is False
    with updates.UpdateLock(home) as lock:
        assert lock.held is True
        assert updates.lock_held(home) is True
    assert updates.lock_held(home) is False
    assert updates.release_lock(home) is True
    with open(updates.lock_path(home), "a+b") as handle:  # a free file can be locked
        assert osplatform.lock_exclusive(handle) is True
        osplatform.unlock(handle)


def test_the_version_on_disk_is_the_codes_own_not_a_stale_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An editable install's metadata names the version of the day it was made, whatever was pulled since."""
    monkeypatch.setattr(updates, "_metadata_version", lambda *args: "0.1.0.dev0")
    (tmp_path / "__init__.py").write_text('"""The program."""\n\n__version__ = "1.2.3"\n', encoding="utf-8")

    assert updates.installed_version(package_root=tmp_path) == "1.2.3"
    assert updates.installed_version(package_root=tmp_path / "gone") == "0.1.0.dev0"
