"""Updates of the program itself: where it came from, what is newer, and how it is installed (ADR 0025 §5).

The program never guesses an address. It reads the origin it was installed from — the PEP 610 ``direct_url.json``
metadata that pip, uv and pipx write, ``uv-receipt.toml``, ``pipx_metadata.json``, or the Git work tree it runs from —
and then asks **that same origin, and no other**, for the newest release tag, or for the newest commit of the branch it
was installed from when the project publishes no release tags. A package installed from an index leaves no such
record, so it is reported as ``UNSUPPORTED`` with the reason: with no address in the code, there is nothing to ask.

A copy that ``pip install .`` made *inside* a clone is a source of its own kind (``clone``). The PEP 610 record names
only a folder, and when that folder is still the work tree of a Git checkout with an ``origin``, the origin and the
branch are asked exactly as they are for a checkout. The copy is not the work tree, though — ``pip`` copied the files
— so the installed files are compared with the folder's: the same content (line endings ignored) means the copy is the
checkout's HEAD, and different content means the folder has moved since and only installing it again says what that
copy is.

Every part of this module answers plain data, so the CLI, the GUI, the MCP server and the Engine show the same facts:

- :class:`UpdateSettings` — the ``[update]`` table. ``mode`` is ``notify`` (the default: an alert with a button, the
  owner decides), ``auto`` (the program installs a newer version by itself when no job runs) or ``off`` (no check).
  An unknown key or an unknown value is an error, like every other ``*Settings.from_config``.
- :func:`install_source` — the :class:`InstallSource` (kind, url, requested revision, commit, branch, path, reason).
  Credentials in a URL are removed before the value is stored, logged or shown, so a private origin's token never
  reaches ``update-state.json``, a log line, an alert or a card.
- :func:`build_id` — a cheap identity of the code on disk. The Engine loops every two seconds and has to notice code
  that was updated by hand without a restart, so the answer is cached by the modification times of the few files it
  reads, and it never raises: a broken ``.git`` directory gives the version text instead of an exception.
- :func:`check` — one question to the origin, one atomic write of ``<home>/update-state.json``, one document. The
  states are ``UP_TO_DATE``, ``AVAILABLE``, ``PINNED``, ``UNSUPPORTED`` and ``ERROR``. An install the owner pinned to
  a tag or a commit is ``PINNED`` and is never offered a newer version — the revision this updater installed itself is
  not a pin (:func:`_follows_its_channel`): a tag or a commit it wrote into the installer's metadata is remembered in
  ``own_revision``, and that installation keeps following its branch or release channel. A machine without a network is
  ``ERROR`` with the previous ``available`` kept, and that is not an alarm.
- :func:`blockers` — why an update cannot start *now*: a job is running, another update is running, the checkout has
  local changes or is on another branch than its remote's default, the installer is not installed, or this version was
  already rolled back once.
- :func:`start_update` — re-check, take ``locks/update.lock``, make a verified database backup, write
  ``<home>/update/plan-<id>.json``, copy :mod:`agi_maestro.update_helper` next to it and start that copy detached with
  the *base* interpreter (``sys._base_executable``, ``-I``), so no file of the environment it replaces is in use while
  it is replaced.
- :func:`finish_update` — read ``<home>/update/result-<id>.json`` once the helper is gone, fold it into
  ``update-state.json`` (``last_result``, the ``failed`` commits that are never offered automatically again, and
  ``own_revision``: the tag this install named, or the commit a rollback put back) and release the lock. A helper that
  died without a result is ``FAILED`` after fifteen minutes.

**The commands, per kind of install.** The helper runs the plan's steps in order and stops at the first failure.

- ``uv``: forward ``uv tool upgrade agi-maestro --reinstall``; rollback ``uv tool install --force --python <same>
  git+<url>@<old commit>``.
- ``pipx``: forward ``pipx upgrade agi-maestro``, or ``pipx install --force git+<url>@<branch>`` when the install is
  pinned; rollback ``pipx install --force git+<url>@<old commit>``.
- ``pip``: forward ``<env python> -m pip install --upgrade git+<url>@<branch>``; rollback
  ``<env python> -m pip install --force-reinstall --no-deps git+<url>@<old commit>``.
- ``clone``: forward ``git fetch`` then ``git merge --ff-only <target>`` in the folder, then ``<env python> -m pip
  install <folder>``; rollback ``git reset --keep <old commit>`` and that install again.
- ``checkout``: forward ``git fetch`` then ``git merge --ff-only <target>``; rollback ``git reset --keep <old
  commit>`` (never ``--hard``).

The uv line is deliberate, and it is the one place where the two directions differ in shape. ``uv tool install
--force ... git+<url>@<commit>`` *pins* the requirement in ``uv-receipt.toml``, and a pinned requirement means a later
``uv tool upgrade`` has nowhere to move: the pin sticks. So the forward step is ``uv tool upgrade agi-maestro
--reinstall``: it re-resolves the requirement uv recorded at install time (a branch, because a tag or a commit install
is ``PINNED`` and never updated), installs its newest commit, and leaves the receipt unpinned, so the next upgrade
works too. The exact commit is used for the rollback and for the one case where the receipt is already pinned — an
earlier rollback left the old commit there, and only an explicit install can move it again; that install names the
branch, so the receipt is a branch again. The pip line keeps the *branch* in the URL for the same reason: a ``git+``
URL that names a commit becomes ``requested_revision`` in ``direct_url.json``, the next check would then call the
install pinned, and updates would stop. The branch is the one the check followed (``branch`` in
``update-state.json``: the checkout's, the installed one, or the remote's default) when the metadata names none, so a
pin is written only for a release tag.

**What is never touched.** The owner's ``config.toml``, the database schema (only its *files* are replaced, and only
after a rollback, when the schema number changed), the checkout's uncommitted changes (a dirty checkout is a blocker,
never a stash), and the working tree of another branch (a checkout on a branch that is not the remote's default is a
blocker). ``git reset --keep`` keeps uncommitted work; ``--hard`` is never used.

**Everything is injectable**, so a test runs the whole flow — check, blockers, start, helper, finish — with a fake
runner, a fake spawn and a fake clock, and no test starts a real installer, a real Engine or a network request. The
seams are the keyword arguments ``run`` (:func:`check`, :func:`blockers`, :func:`start_update`), ``spawn``
(:func:`start_update`), ``backup`` (:func:`start_update`) and ``now`` (all three).

**Files this module owns**, all under the data directory: ``update-state.json``, ``locks/update.lock``,
``update/plan-<id>.json``, ``update/result-<id>.json``, ``update/helper-<id>.py``, ``update/update-<id>.log`` and, for
a database backup taken before an update, ``backups/update/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import unquote, urlparse

from agi_maestro import __version__, osplatform, paths, redaction

DISTRIBUTION = "agi-maestro"
# The console script's name: what the lock records as its owner. The installer's commands take the *distribution*
# name, ``agi-maestro``, because that is what uv and pipx recorded when they installed it.
PROGRAM_NAME = "agimaestro"

# ``[update] mode``: what follows a check (ADR 0025 §5).
MODE_NOTIFY = "notify"
MODE_AUTO = "auto"
MODE_OFF = "off"
MODES: tuple[str, ...] = (MODE_NOTIFY, MODE_AUTO, MODE_OFF)
DEFAULT_MODE = MODE_NOTIFY
MODE_KEYS = ("mode",)

# Where the program was installed from.
KIND_UV = "uv"
KIND_PIPX = "pipx"
KIND_PIP = "pip"
KIND_CHECKOUT = "checkout"
KIND_CLONE = "clone"
KIND_UNKNOWN = "unknown"
KINDS: tuple[str, ...] = (KIND_UV, KIND_PIPX, KIND_PIP, KIND_CHECKOUT, KIND_CLONE, KIND_UNKNOWN)

# The answer of one check.
STATUS_UP_TO_DATE = "UP_TO_DATE"
STATUS_AVAILABLE = "AVAILABLE"
STATUS_PINNED = "PINNED"
STATUS_UNSUPPORTED = "UNSUPPORTED"
STATUS_ERROR = "ERROR"
# Not a check result: the mode is off, so nothing was asked and nothing was written.
STATUS_OFF = "OFF"

# The status of an update that has not happened yet (what :func:`start_update` answers instead of ``STARTED``).
STATUS_STARTED = "STARTED"
STATUS_BLOCKED = "BLOCKED"
STATUS_NOTHING_TO_DO = "NOTHING_TO_DO"

# The helper's own answer, recorded in ``result-<id>.json`` (ADR 0025 §5).
RESULT_DONE = "DONE"
RESULT_ROLLED_BACK = "ROLLED_BACK"
RESULT_FAILED = "FAILED"

# How long one question to the origin may take: `git ls-remote` answers in well under a second on a working network.
CHECK_TIMEOUT_SECONDS = 20.0
# How long the helper has in each stage. The stop is bounded because the Engine drains its children (30 s) and then
# exits; the start is the number ADR 0025 §5 names for "the new Engine answers".
STOP_TIMEOUT_SECONDS = 60.0
START_TIMEOUT_SECONDS = 120.0
INSTALL_TIMEOUT_SECONDS = 900.0
VERIFY_TIMEOUT_SECONDS = 120.0
# A helper that is gone, or that left no result after this long, is a failure (ADR 0025 §5: "the same version is not
# tried again").
HELPER_STALE_SECONDS = 15 * 60
# A Windows file that a reader has open is retried: the replace is brief.
REPLACE_ATTEMPTS = 5
REPLACE_DELAY_SECONDS = 0.05

Runner = Callable[..., Any]
Spawner = Callable[..., Any]
Backup = Callable[[Path, Path], Mapping[str, Any]]


# --- settings -------------------------------------------------------------------------------------------------------

class UpdateConfigError(ValueError):
    """The ``[update]`` table of config.toml is malformed."""


@dataclass(frozen=True)
class UpdateSettings:
    """The ``[update]`` table of config.toml.

    One key, ``mode``: ``notify`` (the default) shows an alert with a button, ``auto`` lets the program install a
    newer version by itself when no job runs, ``off`` does not check at all. Unknown keys and unknown values are
    errors, like ``[repair]`` and ``[policy]``: a typo must not silently leave an update mode at its default, because
    the default is the one that lets the program bring new code to the computer.
    """

    mode: str = DEFAULT_MODE

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "UpdateSettings":
        """Read ``[update]``. An unknown key, an unknown value or a table that is not a table raises."""
        table = (config or {}).get("update", {})
        if not isinstance(table, Mapping):
            raise UpdateConfigError("[update] must be a table.")
        unknown = set(table) - set(MODE_KEYS)
        if unknown:
            raise UpdateConfigError(f"Unknown [update] keys: {sorted(unknown)}.")
        mode = str(table.get("mode", DEFAULT_MODE)).strip().lower()
        if mode not in MODES:
            raise UpdateConfigError(f"update.mode must be one of {list(MODES)}, not {mode!r}.")
        return cls(mode=mode)

    @property
    def checks(self) -> bool:
        """Whether the program asks the origin at all."""
        return self.mode != MODE_OFF

    @property
    def installs_by_itself(self) -> bool:
        """Whether the program may install a newer version without being asked."""
        return self.mode == MODE_AUTO


# --- the layout this module owns ------------------------------------------------------------------------------------

def update_dir(home: Path | str) -> Path:
    """``<home>/update/``: the plans, the results, the copied helper and its log, one file per id."""
    return Path(home) / "update"


def state_path(home: Path | str) -> Path:
    """``<home>/update-state.json``: the answer of the last check, the failed commits and the last result."""
    return Path(home) / "update-state.json"


def lock_path(home: Path | str) -> Path:
    """``<home>/locks/update.lock``: one update at a time, held by the process that is doing the work."""
    return paths.locks_dir(Path(home)) / "update.lock"


def plan_path(home: Path | str, update_id: str) -> Path:
    """``<home>/update/plan-<id>.json``: everything the helper needs, written before anything is installed."""
    return update_dir(home) / f"plan-{update_id}.json"


def result_path(home: Path | str, update_id: str) -> Path:
    """``<home>/update/result-<id>.json``: the helper's answer, written atomically at every step it finishes."""
    return update_dir(home) / f"result-{update_id}.json"


def helper_copy_path(home: Path | str, update_id: str) -> Path:
    """``<home>/update/helper-<id>.py``: the copy of ``update_helper.py`` the detached process runs.

    It is a copy and not the installed file: the helper replaces the package it lives in, so it must not be read from
    inside the environment it replaces (on Windows the file would be locked, and on every platform the code under the
    running interpreter could change mid-run).
    """
    return update_dir(home) / f"helper-{update_id}.py"


def helper_log_path(home: Path | str, update_id: str) -> Path:
    """``<home>/update/update-<id>.log``: the helper's own log, one line per step, with no secrets."""
    return update_dir(home) / f"update-{update_id}.log"


# --- small helpers --------------------------------------------------------------------------------------------------

def _moment(now: Any = None) -> datetime:
    """The moment a document is dated with: a datetime, a clock callable, or now in UTC."""
    if now is None:
        return datetime.now(timezone.utc)
    value = now() if callable(now) else now
    if not isinstance(value, datetime):
        raise TypeError(f"now must be a datetime or a callable, not {type(value).__name__}.")
    return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _scrub_text(value: Any, *, limit: int = 400) -> str:
    """A short, secret-free text: what an error message or a log tail is allowed to look like."""
    text = redaction.redact_text(str(value or ""))
    text = " ".join(text.split())
    return text[:limit]


def scrub_url(url: str | None) -> str | None:
    """A repository address with its credentials removed, never merely masked.

    A private origin can be installed from as ``https://user:<token>@host/owner/repo.git``, and the token in the
    user-information of a URL is a credential like any other: it is removed from the value itself, not replaced by a
    marker, so nothing downstream can reconstruct it. A token in the query string is replaced by ``<REDACTED>``
    because the address is useless without its query and the parameter name still explains it.
    """
    text = str(url or "").strip()
    if not text:
        return None
    text = re.sub(r"(?i)\b([a-z][a-z0-9+.\-]*)://[^/\s@]+@", r"\1://", text)
    text = re.sub(
        r"(?i)([?&](?:token|access_token|private_token|auth|key|apikey|api_key|password|sig|signature)=)[^&#\s]+",
        r"\1<REDACTED>",
        text,
    )
    return redaction.redact_text(text)


def _write_json(target: Path, document: Mapping[str, Any]) -> None:
    """Write JSON atomically and readable by the user only, the way the Engine writes ``engine.json``.

    A temporary file next to the target, then ``os.replace``: a reader either sees the previous document or the new
    one, never half of either. Windows refuses to replace a file another process has open for reading, so the replace
    is retried briefly.
    """
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(document), handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
        osplatform.restrict_to_user(tmp)
        for attempt in range(REPLACE_ATTEMPTS):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt == REPLACE_ATTEMPTS - 1:
                    raise
                time.sleep(REPLACE_DELAY_SECONDS)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _read_json(target: Path) -> dict[str, Any]:
    """The parsed document, or ``{}`` when the file is missing, unreadable or not an object."""
    try:
        raw = Path(target).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _git_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment every ``git`` this module starts gets: it can never stop to ask for a credential."""
    env = dict(os.environ if base is None else base)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    if "GIT_SSH_COMMAND" not in env:
        # An ssh origin whose key has a passphrase fails instead of waiting for a terminal: the answer is ERROR.
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes"
    return env


def _default_run(
    command: Sequence[str],
    *,
    cwd: Path | str | None = None,
    timeout: float = CHECK_TIMEOUT_SECONDS,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run one command without a window, without a terminal and with a timeout; the seam every test replaces."""
    return subprocess.run(
        list(command),
        cwd=None if cwd is None else str(cwd),
        env=None if env is None else dict(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        **osplatform.no_window_kwargs(),
    )


def _exit_code(completed: Any) -> int:
    """A finished command's exit code, with anything unreadable counting as a failure rather than as success."""
    try:
        value = getattr(completed, "returncode", 1)
    except Exception:  # noqa: BLE001 - a runner's own object
        return 1
    try:
        return 1 if value is None else int(value)
    except (TypeError, ValueError):
        return 1


def _result_text(completed: Any) -> str:
    """The scrubbed output of a finished command, stdout first, for a reason or a log line."""
    parts = [str(getattr(completed, "stdout", "") or "").strip()]
    stderr = str(getattr(completed, "stderr", "") or "").strip()
    if stderr:
        parts.append(f"stderr: {stderr}")
    return _scrub_text(" ".join(part for part in parts if part))


# --- the install source ---------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class InstallSource:
    """Where the running program was installed from, and what can be asked about it.

    ``kind`` is ``uv``, ``pipx``, ``pip``, ``checkout``, ``clone`` or ``unknown``. ``url`` is the repository address
    with its credentials removed (see :func:`scrub_url`), ``requested`` the branch, tag or commit the owner asked for
    at the install, ``commit`` the installed commit, ``branch`` the checkout's branch, ``path`` the checkout's work
    tree, and ``reason`` a plain-English sentence for the owner that says how this was found out — or why nothing
    could be. A ``clone`` is a copy an installer made *from* a work tree (``pip install .``): ``path`` is the folder it
    was installed from, and ``commit`` is only known when that copy's files are still the folder's files.
    """

    kind: str
    url: str | None = None
    requested: str | None = None
    commit: str | None = None
    branch: str | None = None
    path: str | None = None
    reason: str = ""

    def as_document(self) -> dict[str, Any]:
        """The JSON-friendly form written to ``update-state.json``; already scrubbed when it was built."""
        return {
            "kind": self.kind,
            "url": self.url,
            "requested": self.requested,
            "commit": self.commit,
            "branch": self.branch,
            "path": self.path,
            "reason": self.reason,
        }

    @property
    def pinned(self) -> bool:
        """Whether the owner asked for one exact revision, so that no newer version is offered."""
        return is_pinned(self.requested)

    @property
    def remote(self) -> bool:
        """Whether the origin is one that can be asked for its refs."""
        return is_remote_url(self.url)


_REMOTE_PREFIXES = ("https://", "http://", "ssh://", "git://", "file://", "git+https://", "git+http://",
                    "git+ssh://", "git+git://", "git+file://")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$", re.IGNORECASE)
# What a package's content is compared by: the files a release consists of, and nothing a build wrote beside them.
PACKAGE_FILE_SUFFIXES: tuple[str, ...] = (".py", ".js", ".json", ".css", ".html", ".txt", ".toml")
_NOT_READ = object()


def is_remote_url(url: str | None) -> bool:
    """Whether an address names something git can be asked for its refs.

    A repository can live on a server, on a share or in a folder of this machine — a bare repository used as a
    mirror, or a clone used as an origin — and ``git ls-remote`` asks all of them the same way. What is *not* an
    origin is an install from a folder that is no Git checkout (PEP 610 ``dir_info``), which
    :func:`_source_from_folder` reports as ``unknown`` before this is reached.
    """
    text = str(url or "").strip()
    lowered = text.lower()
    if not text:
        return False
    if lowered.startswith(_REMOTE_PREFIXES):
        return True
    if lowered.startswith("git@") or re.match(r"^[a-z0-9._\-]+@[a-z0-9.\-]+:", lowered) is not None:
        return True  # the scp-like spelling of an ssh remote
    if len(text) > 2 and text[1] == ":" and text[2] in ("\\", "/"):
        return True  # a Windows drive path: `git ls-remote C:/mirror/repo.git`
    return "/" in text or "\\" in text  # a POSIX or UNC path


def is_pinned(revision: str | None) -> bool:
    """Whether the revision the owner asked for at the install is a tag or a commit rather than a branch.

    The metadata records the revision as text and does not say which of the three it was, so the shape decides: a
    hex string of seven to forty characters is a commit, and a PEP 440 version (``1.2.3``, ``v1.2.3rc1``) is a release
    tag. Anything else is read as a branch — the reading that keeps updates coming, which is why a tag that is not
    shaped like a version is treated as one.
    """
    text = str(revision or "").strip()
    if not text:
        return False
    if _COMMIT_RE.match(text):
        return True
    return parse_version(text) is not None


def _canonical(name: str) -> str:
    """A distribution name compared the way pip compares it (case and ``-``/``_`` insensitive)."""
    return str(name or "").strip().lower().replace("_", "-")


# --- reading the metadata -------------------------------------------------------------------------------------------

def _distribution(name: str = DISTRIBUTION) -> Any:
    """The installed distribution's metadata object, or ``None`` when the package is not installed."""
    try:
        from importlib import metadata
    except Exception:  # pragma: no cover - importlib.metadata is in every supported Python
        return None
    try:
        return metadata.distribution(name)
    except Exception:
        return None


def _metadata_direct_url(name: str = DISTRIBUTION) -> dict[str, Any] | None:
    """PEP 610 ``direct_url.json`` of the distribution, or ``None`` when the install left none."""
    dist = _distribution(name)
    if dist is None:
        return None
    try:
        text = dist.read_text("direct_url.json")
    except Exception:
        return None
    if not text:
        return None
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _metadata_version(name: str = DISTRIBUTION) -> str | None:
    """The distribution's version as its metadata records it."""
    dist = _distribution(name)
    if dist is None:
        return None
    try:
        return str(dist.version or "") or None
    except Exception:
        return None


def _environment_root() -> Path:
    """The interpreter's environment root: where uv's receipt and pipx's metadata live when they installed it."""
    return Path(sys.prefix)


def _project_address(name: str = DISTRIBUTION) -> str | None:
    """The project's own repository address from the installed metadata, or ``None``.

    The advice for an installation that lost its origin needs an address to name, and the distribution's own metadata
    (``Project-URL: Homepage``, ``Home-page``) is the one place this program knows its own: no address is written into
    the code.
    """
    dist = _distribution(name)
    if dist is None:
        return None
    try:
        candidates = [str(entry) for entry in (dist.metadata.get_all("Project-URL") or [])]
        homepage = dist.metadata.get("Home-page")
    except Exception:
        return None
    if homepage:
        candidates.append(str(homepage))
    for entry in candidates:
        address = str(entry or "").split(",")[-1].strip()
        if "://" in address and is_remote_url(address):
            return scrub_url(address)
    return None


def _reinstall_hint(origin: str | None = None) -> str:
    """What the owner can do when a copy installed from a folder cannot update itself.

    The command is the README's, ``uv tool install git+<address>``: the address is the checkout's ``origin`` when it
    could still be read, else the project's own from the installed metadata. With neither, the sentence points at the
    README instead of naming an address this program does not know.
    """
    address = scrub_url(origin) or _project_address()
    if not address:
        return "install it again the way the Install section of the README says"
    base = address[4:] if address.lower().startswith("git+") else address
    return f"install it again with `uv tool install git+{base}`"


def _installer_kind(prefix: Path | None = None) -> str:
    """Which tool built the environment: ``uv``, ``pipx`` or ``pip`` (what is left when neither file is there)."""
    root = Path(prefix) if prefix is not None else _environment_root()
    if (root / "uv-receipt.toml").is_file():
        return KIND_UV
    if (root / "pipx_metadata.json").is_file():
        return KIND_PIPX
    return KIND_PIP


def _split_git_url(text: str) -> tuple[str | None, str | None]:
    """``git+https://host/o/r.git@main`` and ``git+ssh://git@host/o/r.git@v1.2.3`` into address and revision.

    The revision is what follows the last ``@`` only when that ``@`` comes after the last ``/``: the ``git@host``
    user name of an ssh address is not a revision.
    """
    raw = str(text or "").strip()
    if raw.lower().startswith("git+"):
        raw = raw[4:]
    cut = raw.rfind("@")
    if cut > raw.rfind("/") >= 0:
        return raw[:cut], raw[cut + 1:] or None
    return raw, None


def _uv_requirement(prefix: Path | None = None, name: str = DISTRIBUTION) -> dict[str, str] | None:
    """The requirement ``uv tool install`` recorded for the package, as ``{url, revision}``, or ``None``.

    ``uv-receipt.toml`` holds ``[tool] requirements = [...]``, whose entries are either a string
    (``"agi-maestro @ git+https://..."``) or a table naming the package with ``url``/``git`` and
    ``rev``/``tag``/``branch``. Both spellings are read; anything else is left alone.
    """
    root = Path(prefix) if prefix is not None else _environment_root()
    receipt = root / "uv-receipt.toml"
    try:
        import tomllib

        data = tomllib.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    tool = data.get("tool") if isinstance(data, dict) else None
    entries = tool.get("requirements") if isinstance(tool, dict) else None
    for entry in entries or []:
        if isinstance(entry, str):
            head, _, rest = entry.partition("@")
            if _canonical(head.strip()) != _canonical(name) or not rest.strip():
                continue
            url, revision = _split_git_url(rest.strip())
            if url:
                return {"url": url, "revision": revision or ""}
        if isinstance(entry, Mapping) and _canonical(str(entry.get("name", ""))) == _canonical(name):
            url = entry.get("url") or entry.get("git") or ""
            revision = entry.get("rev") or entry.get("tag") or entry.get("branch") or ""
            if not url:
                continue
            plain, from_url = _split_git_url(str(url))
            if plain:
                return {"url": plain, "revision": str(revision or from_url or "")}
    return None


def _pipx_requirement(prefix: Path | None = None, name: str = DISTRIBUTION) -> dict[str, str] | None:
    """The package specification ``pipx`` recorded, as ``{url, revision}``, or ``None``."""
    root = Path(prefix) if prefix is not None else _environment_root()
    data = _read_json(root / "pipx_metadata.json")
    main = data.get("main_package") if isinstance(data, dict) else None
    if not isinstance(main, Mapping) or _canonical(str(main.get("package_name", ""))) != _canonical(name):
        return None
    spec = str(main.get("package_specifier") or main.get("package_or_url") or "")
    if not spec:
        return None
    url, revision = _split_git_url(spec.split()[-1] if " " in spec else spec)
    if not url:
        return None
    return {"url": url, "revision": revision or ""}


def _work_tree_root(start: Path) -> Path | None:
    """The Git work tree ``start`` lives in, or ``None``.

    Four levels are enough for ``<repo>/src/agi_maestro`` and for a flat ``<repo>/agi_maestro``, and the walk stops at
    ``site-packages``/``dist-packages`` so that a virtual environment created *inside* a repository (``repo/.venv``) is
    not mistaken for a checkout of the program.
    """
    current = Path(start).resolve()
    for candidate in [current, *list(current.parents)[:4]]:
        if candidate.name.lower() in ("site-packages", "dist-packages"):
            return None
        if (candidate / ".git").exists():
            return candidate
    return None


def _git_dir(work_tree: Path) -> Path | None:
    """The ``.git`` directory of a work tree: the directory itself, or what a linked worktree's ``.git`` file names."""
    marker = Path(work_tree) / ".git"
    if marker.is_dir():
        return marker
    try:
        text = marker.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if text.lower().startswith("gitdir:"):
        target = text.split(":", 1)[1].strip()
        resolved = (Path(work_tree) / target).resolve() if not Path(target).is_absolute() else Path(target)
        return resolved if resolved.is_dir() else None
    return None


def _git_common_dir(git_dir: Path) -> Path:
    """The shared ``.git`` of a linked worktree (``commondir``), or the directory itself."""
    try:
        text = (Path(git_dir) / "commondir").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return Path(git_dir)
    if not text:
        return Path(git_dir)
    candidate = (Path(git_dir) / text).resolve() if not Path(text).is_absolute() else Path(text)
    return candidate if candidate.is_dir() else Path(git_dir)


def _packed_refs(common_dir: Path) -> dict[str, str]:
    """``refs/...`` to commit from ``packed-refs``; peeled tag lines (``^...``) are skipped."""
    refs: dict[str, str] = {}
    try:
        lines = (Path(common_dir) / "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return refs
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#") or text.startswith("^"):
            continue
        parts = text.split()
        if len(parts) >= 2 and _COMMIT_RE.match(parts[0]):
            refs[parts[1]] = parts[0]
    return refs


def _ref_commit(git_dir: Path, ref: str) -> str | None:
    """The commit one full ref name points at, from its loose file or from ``packed-refs``."""
    common = _git_common_dir(git_dir)
    for base in (Path(git_dir), common):
        try:
            text = (base / ref).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if _COMMIT_RE.match(text):
            return text
    return _packed_refs(common).get(ref)


def _read_git_head(git_dir: Path) -> tuple[str | None, str | None]:
    """The checkout's ``(branch, commit)`` read from the ``.git`` files, without starting git.

    Handles the three shapes a HEAD has: a symbolic ref to a branch (whose commit is a loose file, or an entry in
    ``packed-refs``), a detached HEAD (the commit is the file itself), and a linked worktree (HEAD in the worktree's
    own git directory, refs in the shared one). A ref that is not ``refs/heads/...`` is reported as no branch.
    """
    try:
        text = (Path(git_dir) / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None, None
    if text.startswith("ref:"):
        ref = text.split(":", 1)[1].strip()
        branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else None
        return branch, _ref_commit(git_dir, ref)
    if _COMMIT_RE.match(text):
        return None, text
    return None, None


def _origin_url(git_dir: Path) -> str | None:
    """``remote.origin.url`` from the ``.git/config`` file, scrubbed, or ``None``.

    The file is read line by line rather than with a parser: git's configuration has its own quoting rules, and one
    section's ``url`` is all this needs. A repository without an ``origin`` has no address to ask, which is a fact
    :func:`check` reports instead of an error.
    """
    common = _git_common_dir(git_dir)
    for base in (Path(git_dir), common):
        try:
            lines = (base / "config").read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        section = None
        for line in lines:
            text = line.strip()
            if not text or text.startswith(("#", ";")):
                continue
            if text.startswith("["):
                section = text.strip("[]").strip()
                continue
            if section == 'remote "origin"':
                key, _, value = text.partition("=")
                if key.strip().lower() == "url" and value.strip():
                    return scrub_url(value.strip())
    return None


def _source_from_checkout(root: Path) -> InstallSource:
    """The install source of a program that runs from a Git work tree (also an editable install)."""
    git_dir = _git_dir(root)
    if git_dir is None:
        return InstallSource(
            kind=KIND_UNKNOWN,
            path=str(root),
            reason=f"the package runs from {root}, which looks like a checkout but has no readable .git.",
        )
    branch, commit = _read_git_head(git_dir)
    url = _origin_url(git_dir)
    where = f"branch {branch}" if branch else "a detached HEAD"
    if url is None:
        reason = f"the package runs from the Git checkout at {root} ({where}), which has no origin remote."
    else:
        reason = f"the package runs from the Git checkout at {root}, on {where}."
    return InstallSource(kind=KIND_CHECKOUT, url=url, commit=commit, branch=branch, path=str(root), reason=reason)


def _work_tree_path(source: InstallSource) -> Path | None:
    """The work tree a kind is asked and moved through: a checkout's own, or the one a copy was installed from."""
    if source.kind in (KIND_CHECKOUT, KIND_CLONE) and source.path:
        return Path(source.path)
    return None


def _work_tree_head(path: Path | str) -> str | None:
    """The commit a work tree is on, read from its ``.git`` files without starting git."""
    git_dir = _git_dir(Path(path))
    if git_dir is None:
        return None
    return _read_git_head(git_dir)[1]


def _folder_from_url(text: str | None) -> Path | None:
    """The local folder a PEP 610 ``dir_info`` URL names, or ``None`` when it names none.

    ``urllib``'s own conversion is deliberately not used: one spelling imports the network stack into a module the
    Engine's loop imports, the other is platform-specific, and this is one string.
    """
    raw = str(text or "").strip()
    if not raw:
        return None
    parts = urlparse(raw)
    path = unquote(parts.path if parts.scheme else raw).strip()
    if parts.scheme.lower() == "file" and parts.netloc and parts.netloc.lower() != "localhost":
        path = f"//{parts.netloc}{path}"  # a UNC share
    if osplatform.IS_WINDOWS and re.match(r"^/[a-zA-Z]:", path):
        path = path[1:]  # `/C:/x` is how a Windows path is written in a URL
    folder = Path(path)
    return folder if folder.is_absolute() else None


def _package_files(root: Path | str) -> list[Path]:
    """The files whose content is the code of a package, in a stable order.

    Only the extensions a release consists of are read: a ``.pyc`` or a cache folder differs between two installations
    of the same source, and a build artefact is not what a copy is.
    """
    base = Path(root)
    found: list[Path] = []
    try:
        for path in base.rglob("*"):
            try:
                if path.is_file() and path.suffix.lower() in PACKAGE_FILE_SUFFIXES:
                    found.append(path)
            except OSError:
                continue
    except OSError:
        return []
    return sorted(found, key=lambda path: path.relative_to(base).as_posix())


def _package_digest(root: Path | str) -> str | None:
    """A content hash of a package's files, or ``None`` when it has none to hash.

    Line endings are normalised first: the same source checked out with ``core.autocrlf`` on one computer and off on
    another, and the copy ``pip`` made of it, are the same source. ``None`` means "nothing to compare", never "equal".
    """
    base = Path(root)
    files = _package_files(base)
    if not files:
        return None
    digest = hashlib.sha256()
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            return None
        digest.update(path.relative_to(base).as_posix().encode("utf-8") + b"\0")
        digest.update(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n") + b"\0")
    return digest.hexdigest()


def _package_folder(root: Path, name: str) -> Path | None:
    """The package folder of a checkout, in either layout: a ``src/`` tree, or the flat one at the top."""
    for candidate in (Path(root) / "src" / name, Path(root) / name):
        if candidate.is_dir():
            return candidate
    return None


def _source_from_folder(
    folder: Path,
    installer: str,
    *,
    url: str | None,
    package_root: Path | None,
) -> InstallSource:
    """The source of a copy an installer made from a local folder.

    ``pip install .`` in a clone copies the files into the environment and records the folder, not the repository, so
    the folder is all there is to ask. When it is still the work tree of a Git checkout with an ``origin``, the copy is
    a ``clone``: the origin's branch is followed and the folder is what is installed again. A folder that is gone, is
    no work tree or has no origin is ``unknown``, with the sentence that names the command which gives the owner a
    working installation again instead of only the fact that something is missing.
    """
    path = Path(folder)
    if not path.is_dir():
        return InstallSource(
            kind=KIND_UNKNOWN,
            url=url,
            reason=f"the package was installed with {installer} from {path}, which is gone: {_reinstall_hint()}.",
        )
    git_dir = _git_dir(path)
    if git_dir is None:
        return InstallSource(
            kind=KIND_UNKNOWN,
            url=url,
            reason=f"the package was installed with {installer} from {path}, which is not a Git checkout: "
                   f"{_reinstall_hint()}.",
        )
    branch, head = _read_git_head(git_dir)
    origin = _origin_url(git_dir)
    if origin is None:
        return InstallSource(
            kind=KIND_UNKNOWN,
            url=url,
            reason=f"the package was installed with {installer} from the Git checkout at {path}, which has no origin "
                   f"remote: {_reinstall_hint()}.",
        )
    if head is None:
        return InstallSource(
            kind=KIND_UNKNOWN,
            url=url,
            reason=f"the package was installed with {installer} from the Git checkout at {path}, whose HEAD cannot be "
                   f"read: {_reinstall_hint(origin)}.",
        )
    # The copy is the files pip made, so the folder's files are what tells which commit it is: the same content means
    # it is HEAD, and different content means the folder moved since the install and the copy is of another commit.
    same = False
    if package_root is not None:
        installed = _package_digest(package_root)
        tree_package = _package_folder(path, Path(package_root).name)
        same = installed is not None and tree_package is not None and _package_digest(tree_package) == installed
    where = f"branch {branch}" if branch else "a detached HEAD"
    if same:
        reason = (f"the package was installed with {installer} from the Git checkout at {path}, on {where}, and its "
                  f"files are that commit's.")
    else:
        reason = (f"the package was installed with {installer} from the Git checkout at {path}, on {where}, and that "
                  f"folder has moved since: the files it has now are not the ones this copy was made of.")
    return InstallSource(kind=KIND_CLONE, url=origin, commit=head if same else None, branch=branch, path=str(path),
                         reason=reason)


def _source_from_metadata(
    meta: Mapping[str, Any],
    installer: str,
    *,
    receipt: Mapping[str, str] | None = None,
    package_root: Path | None = None,
) -> InstallSource:
    """The install source described by PEP 610 metadata, with the installer's own receipt as a fallback."""
    url = scrub_url(str(meta.get("url") or "") or None)
    vcs = meta.get("vcs_info") if isinstance(meta.get("vcs_info"), Mapping) else None
    if vcs is not None:
        vcs_name = str(vcs.get("vcs") or "").strip().lower()
        if vcs_name and vcs_name != "git":
            return InstallSource(
                kind=KIND_UNKNOWN,
                url=url,
                reason=f"the package was installed with {installer} from a {vcs_name} repository, "
                       f"which this updater does not handle.",
            )
        requested = str(vcs.get("requested_revision") or "").strip() or None
        commit = str(vcs.get("commit_id") or "").strip() or None
        if not requested and receipt:
            requested = receipt.get("revision") or None
        where = f", pinned to {requested}" if is_pinned(requested) else (
            f", on branch {requested}" if requested else "")
        return InstallSource(
            kind=installer,
            url=url,
            requested=requested,
            commit=commit,
            reason=f"the package was installed with {installer} from {url}{where}.",
        )
    if meta.get("dir_info") is not None:
        # PEP 610 `dir_info`: the installer copied the files from a folder. The folder is the only record there is —
        # and a folder that is a Git checkout with an origin is a source this updater can ask (a `clone`).
        info = meta.get("dir_info") if isinstance(meta.get("dir_info"), Mapping) else {}
        local = str(meta.get("url") or "") or "a local folder"
        folder = _folder_from_url(meta.get("url"))
        if folder is not None and not info.get("editable"):
            return _source_from_folder(folder, installer, url=url, package_root=package_root)
        return InstallSource(
            kind=KIND_UNKNOWN,
            url=url,
            reason=f"the package was installed with {installer} from {local}, which has no origin to ask for a "
                   f"newer version.",
        )
    if url is None or not is_remote_url(url):
        return InstallSource(
            kind=KIND_UNKNOWN,
            reason=f"the package was installed with {installer} but the metadata names no address to ask.",
        )
    if receipt:
        return InstallSource(
            kind=installer,
            url=scrub_url(receipt.get("url")) or url,
            requested=receipt.get("revision") or None,
            reason=f"the package was installed with {installer} from {url}, read from the installer's receipt.",
        )
    return InstallSource(
        kind=KIND_UNKNOWN,
        url=url,
        reason=f"the package was installed with {installer} from {url}, but neither the metadata nor "
               f"{installer} records which revision was asked for.",
    )


def install_source(
    *,
    package_root: Path | None = None,
    prefix: Path | None = None,
    distribution: str = DISTRIBUTION,
    direct_url: Any = _NOT_READ,
) -> InstallSource:
    """Where the running program came from: the checkout, the installer and its receipt, or nothing (ADR 0025 §5).

    A package that runs from a Git work tree — including an editable install, whose imports resolve into the
    repository — is a ``checkout``: the branch and commit come from the ``.git`` files and the address from the
    ``origin`` remote, so no git process runs to answer this. Otherwise the PEP 610 metadata decides: the URL and the
    requested revision (a branch, tag or commit), and ``uv-receipt.toml``/``pipx_metadata.json`` say which tool built
    the environment. A ``dir_info`` record whose folder is a Git checkout with an ``origin`` is a ``clone``: a copy of
    that work tree, whose commit is only known while its files are still the folder's files. When the metadata is
    missing or names a folder that cannot be asked there is no origin, and the answer is ``unknown`` with a sentence
    for the owner rather than a built-in address.

    ``direct_url`` is the metadata document itself; a test passes it instead of reading the installation. Credentials
    inside a URL are removed by :func:`scrub_url` before anything is returned.
    """
    root = Path(package_root) if package_root is not None else paths.package_root()
    env_root = Path(prefix) if prefix is not None else _environment_root()
    work_tree = _work_tree_root(root)
    if work_tree is not None:
        return _source_from_checkout(work_tree)
    meta = _metadata_direct_url(distribution) if direct_url is _NOT_READ else direct_url
    installer = _installer_kind(env_root)
    receipt = None
    if installer == KIND_UV:
        receipt = _uv_requirement(env_root, distribution)
    elif installer == KIND_PIPX:
        receipt = _pipx_requirement(env_root, distribution)
    if not isinstance(meta, Mapping) or not meta:
        if receipt:
            url = scrub_url(receipt.get("url"))
            revision = receipt.get("revision") or None
            where = f", pinned to {revision}" if is_pinned(revision) else (
                f", on branch {revision}" if revision else "")
            return InstallSource(
                kind=installer,
                url=url,
                requested=revision,
                reason=f"the package was installed with {installer} from {url}{where}, read from the installer's "
                       f"receipt.",
            )
        return InstallSource(
            kind=KIND_UNKNOWN,
            reason="the installation left no record of where it came from: no PEP 610 direct_url.json, no uv or pipx "
                   "receipt, and the package does not run from a Git checkout.",
        )
    return _source_from_metadata(meta, installer, receipt=receipt, package_root=root)


# --- the version and its order --------------------------------------------------------------------------------------

_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
_VERSION_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+))?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+))?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.IGNORECASE | re.VERBOSE,
)


@dataclass(frozen=True)
class Version:
    """A PEP 440 version, parsed so that release tags can be ordered without a new dependency."""

    text: str
    epoch: int
    release: tuple[int, ...]
    pre: tuple[str, int] | None
    post: int | None
    dev: int | None
    local: str | None

    def key(self) -> tuple[Any, ...]:
        """The sort key of PEP 440: epoch, release, pre-release, post-release, development, local.

        A development release of a version comes before its pre-releases, which come before the final release; a
        post-release comes after it. The sentinels are tuples so that a missing part compares without exceptions.
        """
        release = list(self.release)
        while len(release) < 4:
            release.append(0)
        if self.pre is None and self.post is None and self.dev is not None:
            pre: tuple[Any, ...] = (-1, 0, 0)
        elif self.pre is None:
            pre = (2, 0, 0)
        else:
            pre = (0, _PRE_RANK.get(self.pre[0], 3), self.pre[1])
        post: tuple[Any, ...] = (-1, 0) if self.post is None else (0, self.post)
        dev: tuple[Any, ...] = (1, 0) if self.dev is None else (0, self.dev)
        local: tuple[Any, ...] = (0, "") if not self.local else (1, self.local)
        return (self.epoch, tuple(release), pre, post, dev, local)


def parse_version(text: str | None) -> Version | None:
    """A PEP 440 version, or ``None`` when the text is not one (``main``, ``release-2024``, a sentence)."""
    raw = str(text or "").strip()
    match = _VERSION_RE.match(raw)
    if match is None:
        return None
    release_text = match.group("release")
    pre = match.group("pre_l")
    post = match.group("post_n1") or match.group("post_n2")
    dev = match.group("dev_n")
    return Version(
        text=raw,
        epoch=int(match.group("epoch") or 0),
        release=tuple(int(part) for part in release_text.split(".")),
        pre=(pre.lower(), int(match.group("pre_n"))) if pre else None,
        post=int(post) if post else None,
        dev=int(dev) if dev else None,
        local=match.group("local"),
    )



def installed_version(distribution: str = DISTRIBUTION, *, package_root: Path | None = None) -> str | None:
    """The version of the program on disk: the one its ``__init__`` names, else the installed metadata's.

    The metadata of a program that runs from a clone (``pip install -e .``) is written once, at the install: after a
    pull it still names the old version, and every release would look newer than what runs.
    """
    root = Path(package_root) if package_root is not None else paths.package_root()
    try:
        text = (root / "__init__.py").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        text = ""
    match = re.search(r"""^__version__\s*=\s*["']([^"']+)["']""", text, re.MULTILINE)
    return match.group(1) if match else _metadata_version(distribution)


# --- the identity of the code on disk -------------------------------------------------------------------------------

_BUILD_ID_CACHE: dict[tuple[Any, ...], str] = {}


def _mtime_signature(target: Path) -> tuple[str, int, int] | None:
    """One file's identity for the cache: its path, modification time and size."""
    try:
        stat = Path(target).stat()
    except OSError:
        return None
    return (str(target), int(stat.st_mtime_ns), int(stat.st_size))


def _build_id_files(source: InstallSource, package_root: Path | None = None) -> list[Path]:
    """The files whose content decides the identity: the checkout's HEAD and its ref, the copy's own files, or the
    install metadata."""
    if source.kind == KIND_CHECKOUT and source.path:
        git_dir = _git_dir(Path(source.path))
        if git_dir is None:
            return []
        files = [git_dir / "HEAD"]
        try:
            text = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            text = ""
        if text.startswith("ref:"):
            ref = text.split(":", 1)[1].strip()
            for base in (git_dir, _git_common_dir(git_dir)):
                files.append(base / ref)
        files.append(_git_common_dir(git_dir) / "packed-refs")
        return files
    if source.kind == KIND_CLONE:
        # A copy is the files, not the folder: the folder moving without an install is not new code.
        return _package_files(Path(package_root) if package_root is not None else paths.package_root())
    prefix = _environment_root()
    return [prefix / "uv-receipt.toml", prefix / "pipx_metadata.json"]


def build_id(
    *,
    package_root: Path | None = None,
    prefix: Path | None = None,
    source: InstallSource | None = None,
) -> str:
    """A cheap identity of the code on disk: the installed commit, else the checkout's HEAD, else the version text.

    The Engine compares this every two seconds with the identity it started with, so code that was updated by hand is
    running after the next pass instead of after the next restart (ADR 0025 §5). It is therefore built to be cheap
    and harmless:

    - The ``.git`` files are read directly — ``HEAD``, the branch's loose ref or ``packed-refs``, and a worktree's
      ``commondir`` — so no git process is started, and a detached HEAD or a linked worktree is handled.
    - The answer is cached by the modification times and sizes of exactly the files it read, so a change to the
      checkout invalidates it and a loop that asks twice a second does no work at all.
    - It never raises: a checkout with an unreadable ``.git``, a metadata file that cannot be parsed and a version
      that cannot be found all end as a plain text identity, never as an exception in the loop.

    The text is ``git:<commit>`` for a checkout, ``files:<digest>`` for a copy installed from one, ``commit:<sha>`` for
    an installed commit and ``version:<text>`` otherwise, so two installations of the same version are told apart when
    their commits differ. A ``clone`` is identified by its own installed files and not by the folder's HEAD: the
    folder moving without an install is not new code, and an install of it is.
    """
    try:
        root = Path(package_root) if package_root is not None else paths.package_root()
        chosen = source if source is not None else install_source(package_root=root, prefix=prefix)
        signature_values = [_mtime_signature(target) for target in _build_id_files(chosen, root)]
        # The commit is part of the identity: pip writes no file whose mtime moves on an upgrade of the same version,
        # so a manual install of another commit would otherwise stay unseen until the next restart.
        signature = (chosen.kind, chosen.path, chosen.requested, chosen.commit, tuple(signature_values))
        cached = _BUILD_ID_CACHE.get(signature)
        if cached is not None:
            return cached
        if chosen.kind == KIND_CHECKOUT and chosen.path:
            git_dir = _git_dir(Path(chosen.path))
            _, commit = _read_git_head(git_dir) if git_dir is not None else (None, None)
            identity = f"git:{commit}" if commit else f"version:{installed_version(package_root=root)}"
        elif chosen.kind == KIND_CLONE:
            identity = f"files:{_package_digest(root) or installed_version(package_root=root)}"
        elif chosen.commit:
            identity = f"commit:{chosen.commit}"
        else:
            identity = f"version:{installed_version(package_root=root)}"
        if len(_BUILD_ID_CACHE) > 32:
            _BUILD_ID_CACHE.clear()
        _BUILD_ID_CACHE[signature] = identity
        return identity
    except Exception:  # noqa: BLE001 - the Engine's loop must never die of a build identity
        try:
            return f"version:{installed_version(package_root=package_root)}"
        except Exception:  # noqa: BLE001
            return f"version:{__version__}"


# --- the origin's answer --------------------------------------------------------------------------------------------

def _parse_ls_remote(text: str) -> dict[str, str]:
    """``git ls-remote`` output into ``{full ref name: commit}``, with an annotated tag's peeled commit preferred."""
    refs: dict[str, str] = {}
    peeled: dict[str, str] = {}
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not _COMMIT_RE.match(parts[0]):
            continue
        commit, name = parts[0], parts[1]
        if name.endswith("^{}"):
            peeled[name[:-3]] = commit
        else:
            refs[name] = commit
    for name, commit in peeled.items():
        refs[name] = commit
    return refs


def _release_tags(refs: Mapping[str, str]) -> list[tuple[Version, str, str]]:
    """The release tags of a remote: ``v`` followed by a PEP 440 version, in PEP 440 order, newest last."""
    found: list[tuple[Version, str, str]] = []
    for name, commit in refs.items():
        if not name.startswith("refs/tags/"):
            continue
        tag = name[len("refs/tags/"):]
        if not tag.lower().startswith("v"):
            continue
        version = parse_version(tag[1:])
        if version is None or len(version.release) < 2:
            continue
        found.append((version, tag, commit))
    found.sort(key=lambda item: (item[0].key(), item[1]))
    return found


def _heads(refs: Mapping[str, str]) -> dict[str, str]:
    """The remote's branches as ``{branch: commit}``."""
    return {name[len("refs/heads/"):]: commit for name, commit in refs.items() if name.startswith("refs/heads/")}


def _checkout_default_branch(source: InstallSource) -> str | None:
    """The name ``origin/HEAD`` points at in the work tree, when git recorded one."""
    tree = _work_tree_path(source)
    if tree is None:
        return None
    git_dir = _git_dir(tree)
    if git_dir is None:
        return None
    for base in (git_dir, _git_common_dir(git_dir)):
        try:
            text = (base / "refs" / "remotes" / "origin" / "HEAD").read_text(encoding="utf-8",
                                                                               errors="replace").strip()
        except OSError:
            continue
        if text.startswith("ref:"):
            ref = text.split(":", 1)[1].strip()
            if ref.startswith("refs/remotes/origin/"):
                return ref[len("refs/remotes/origin/"):]
    return None


def _choose_branch(source: InstallSource, heads: Mapping[str, str]) -> str | None:
    """Which branch to compare against: the work tree's, the installed one, or the remote's default.

    The first two are answered even when the remote does not have them: an owner whose branch was renamed is told
    that the origin no longer has it, instead of being given the head of a branch they never installed from.
    """
    if _work_tree_path(source) is not None and source.branch:
        return source.branch
    requested = str(source.requested or "").strip()
    if requested and not is_pinned(requested):
        return requested
    recorded = _checkout_default_branch(source)
    if recorded and recorded in heads:
        return recorded
    for name in ("main", "master"):
        if name in heads:
            return name
    if len(heads) == 1:
        return next(iter(heads))
    return None


def _install_branch(source: InstallSource, state: Mapping[str, Any] | None = None) -> str | None:
    """The branch an installer's URL should keep naming, so that the request does not become a pin.

    It is the work tree's own branch, the branch the metadata asked for, or the branch the check followed — the
    remote's default, recorded in ``update-state.json`` — for an install whose metadata names no revision at all.
    Naming it installs the head of that channel and leaves the installer's metadata naming a branch, which is what
    keeps the next check from reading the install as the owner's pin. An explicit revision the owner asked for is
    theirs and is answered as it stands.
    """
    if _work_tree_path(source) is not None and source.branch:
        return source.branch
    requested = str(source.requested or "").strip()
    if requested and not is_pinned(requested):
        return requested
    followed = str((state or {}).get("branch") or "").strip()
    return followed or None


def _follows_its_channel(source: InstallSource, state: Mapping[str, Any] | None) -> bool:
    """Whether a ``pinned`` request is the revision this updater installed itself rather than the owner's pin.

    An installer records whatever revision its URL asked for (PEP 610 ``requested_revision``, ``uv-receipt.toml``), so
    an install that named a tag or a commit reads back as a pin. ``update-state.json`` records the revision the updater
    itself installed (``own_revision``): a request that equals it came from the program, and the installation keeps
    following its branch or release channel. A pin the owner made is not that revision, and stays ``PINNED``.
    """
    if not source.pinned:
        return False
    requested = str(source.requested or "").strip().lower()
    own = str((state or {}).get("own_revision") or "").strip().lower()
    return bool(requested) and bool(own) and requested == own


_OFFLINE_MARKERS = (
    "could not resolve host", "unable to access", "connection timed out", "connection refused",
    "network is unreachable", "temporary failure in name resolution", "failed to connect", "no route to host",
    "operation timed out", "the remote end hung up", "early eof", "ssl certificate", "proxy", "timed out",
)


def _looks_offline(detail: str) -> bool:
    """Whether a failed question to the origin failed because the machine is not on the network."""
    lowered = str(detail or "").lower()
    return any(marker in lowered for marker in _OFFLINE_MARKERS)


def _ask_origin(
    source: InstallSource,
    *,
    run: Runner | None = None,
    timeout: float = CHECK_TIMEOUT_SECONDS,
) -> tuple[dict[str, str], str | None, bool]:
    """Ask the origin for its refs: ``(refs, error text, offline)``.

    The command is exactly ``git ls-remote --tags --heads <url>`` — a checkout (and a copy installed from one) asks
    its own ``origin``, in its own directory, so no address is ever built in the code. It runs with a timeout, without
    a terminal and with the credential prompt switched off, so a private origin cannot stop to ask for a password the
    program must not type.
    """
    if _work_tree_path(source) is not None:
        command = ["git", "ls-remote", "--tags", "--heads", "origin"]
        cwd: Path | str | None = source.path
    else:
        if not source.url:
            return {}, "the install names no origin to ask.", False
        command = ["git", "ls-remote", "--tags", "--heads", source.url]
        cwd = None
    try:
        completed = (run or _default_run)(command, cwd=cwd, timeout=timeout, env=_git_environment())
    except subprocess.TimeoutExpired:
        return {}, f"git ls-remote did not answer within {timeout:g} s.", True
    except (OSError, ValueError) as exc:
        return {}, f"git ls-remote could not be started: {exc}", False
    if _exit_code(completed) != 0:
        detail = _result_text(completed) or "git ls-remote failed"
        return {}, detail, _looks_offline(detail)
    return _parse_ls_remote(str(getattr(completed, "stdout", "") or "")), None, False


# --- the state file -------------------------------------------------------------------------------------------------

def read_state(home: Path | str) -> dict[str, Any]:
    """``update-state.json`` as a document; ``{}`` when it does not exist or cannot be read."""
    return _read_json(state_path(home))


def _available_document(version: str | None, tag: str | None, commit: str | None) -> dict[str, Any]:
    """The ``available`` block: a release tag's version and tag, or a branch head's commit alone."""
    return {"version": version, "tag": tag, "commit": commit}


def _state_document(
    *,
    checked_at: str,
    source: InstallSource,
    installed: Mapping[str, Any],
    available: Mapping[str, Any] | None,
    status: str,
    reason: str,
    failed: Iterable[str],
    last_result: Mapping[str, Any] | None,
    pending: Mapping[str, Any] | None = None,
    offline: bool = False,
    own_revision: str | None = None,
    branch: str | None = None,
) -> dict[str, Any]:
    """The document ``update-state.json`` holds, and the one :func:`check` answers.

    ``own_revision`` is the revision this updater installed itself, which the next check reads to tell its own installs
    from the owner's pin (:func:`_follows_its_channel`), and ``branch`` the branch the check followed — the remote's
    default when the origin publishes no release tag — which is what an install keeps in its URL.
    """
    return {
        "checked_at": checked_at,
        "source": source.as_document(),
        "installed": dict(installed),
        "available": None if available is None else dict(available),
        "status": status,
        "reason": reason,
        "failed": [str(item) for item in failed],
        "last_result": None if last_result is None else dict(last_result),
        "pending": None if pending is None else dict(pending),
        "offline": bool(offline),
        "own_revision": own_revision or None,
        "branch": branch or None,
    }


def check(
    home: Path | str,
    *,
    now: Any = None,
    run: Runner | None = None,
    config: Mapping[str, Any] | None = None,
    source: InstallSource | None = None,
    version: str | None = None,
    package_root: Path | None = None,
    timeout: float = CHECK_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Ask the origin once and write ``update-state.json`` atomically; answer the same document.

    The answer is ``checked_at``, ``source``, ``installed {version, commit}``, ``available {version, tag, commit}`` or
    ``null``, ``status``, a scrubbed ``reason``, ``failed`` (the commits whose installation was rolled back, which are
    never offered again automatically), ``last_result``, ``pending`` and ``offline``.

    The statuses, and what each means for the owner:

    - ``UP_TO_DATE``: the newest release tag (or the branch's head commit) is what is installed.
    - ``AVAILABLE``: something newer exists. In ``notify`` mode it becomes an alert with a button; in ``auto`` mode
      the program installs it when no job runs. A copy installed from a clone answers this as soon as the folder's
      files are not the installed files, without asking: installing that folder again is the update.
    - ``PINNED``: the install was pinned to a tag or a commit by the owner, so no update is offered at all.
    - ``UNSUPPORTED``: the installation left no origin to ask (an index, a local directory, a repository without an
      ``origin``). Nothing is wrong; there is simply nothing to ask.
    - ``ERROR``: the question failed. ``offline`` is true when the failure was the network, and the previous
      ``available`` is kept in that case — being on a train is not a reason to forget that a new version exists, and
      it is not a reason for an alarm either.

    A malformed ``[update]`` table raises :class:`UpdateConfigError`, like every other settings table: a typo must not
    silently change what the program does with new code. With ``mode = off`` nothing is asked and nothing is written;
    the answer is an ``OFF`` document, and the caller shows nothing.
    """
    moment = _moment(now)
    home_path = Path(home)
    settings = UpdateSettings.from_config(config if config is not None else paths.load_config())
    previous = read_state(home_path)
    failed = [str(item) for item in (previous.get("failed") or [])]
    last_result = previous.get("last_result") if isinstance(previous.get("last_result"), Mapping) else None
    pending = previous.get("pending") if isinstance(previous.get("pending"), Mapping) else None
    chosen = source if source is not None else install_source(package_root=package_root)
    resolved_version = version if version is not None else installed_version(package_root=package_root)
    document = _state_document(
        checked_at=_iso(moment),
        source=chosen,
        installed={"version": resolved_version, "commit": chosen.commit},
        available=previous.get("available") if isinstance(previous.get("available"), Mapping) else None,
        status=STATUS_ERROR,
        reason="",
        failed=failed,
        last_result=last_result,
        pending=pending,
        own_revision=str(previous.get("own_revision") or "") or None,
        branch=str(previous.get("branch") or "") or None,
    )
    if not settings.checks:
        return {**document, "status": STATUS_OFF, "available": None,
                "reason": "the [update] mode is off, so nothing was asked."}
    if chosen.kind == KIND_UNKNOWN or not chosen.remote:
        document.update(
            status=STATUS_UNSUPPORTED,
            available=None,
            reason=chosen.reason or "this installation names no origin to ask for a newer version.",
        )
    elif chosen.pinned and not _follows_its_channel(chosen, previous):
        document.update(
            status=STATUS_PINNED,
            available=None,
            reason=f"the install was pinned to {chosen.requested!r}, so it is not updated automatically.",
        )
    elif chosen.kind == KIND_CLONE and not chosen.commit:
        # `pip install .` copied a checkout and the folder has moved since: what runs is no commit this record names,
        # so only installing the folder again says what the copy is. Nothing is asked: the answer does not need the
        # origin, and the folder is the update.
        head = _work_tree_head(chosen.path or "")
        if head is None:
            document.update(
                status=STATUS_UNSUPPORTED,
                available=None,
                reason=chosen.reason or "the checkout this copy was installed from cannot be read.",
            )
        else:
            # Not an update the program may start: the code that runs is no commit it could put back afterwards.
            document.update(
                status=STATUS_UNSUPPORTED,
                available=None,
                reason=f"the folder this copy was installed from has changed since then ({chosen.path}). Install it "
                       f"once more with `python -m pip install \"{chosen.path}\"`; after that the updates go on.",
            )
    else:
        refs, error, offline = _ask_origin(chosen, run=run, timeout=timeout)
        if error is not None:
            document.update(status=STATUS_ERROR, reason=_scrub_text(error), offline=offline)
        else:
            available, status, reason = _newest_answer(chosen, refs, resolved_version, failed)
            # The branch the check followed when there is no release tag to follow: an install keeps it in its URL,
            # so the installer's metadata names a branch and the next check does not read the install as a pin.
            followed = None if _release_tags(refs) else _choose_branch(chosen, _heads(refs))
            document.update(available=available, status=status, reason=reason, branch=followed)
    try:
        _write_json(state_path(home_path), document)
    except OSError:
        # A state file that cannot be written is not a failed check: the answer is still true, and the next check
        # tries again.
        pass
    return document


def _newest_answer(
    source: InstallSource,
    refs: Mapping[str, str],
    installed: str | None,
    failed: Sequence[str],
) -> tuple[dict[str, Any] | None, str, str]:
    """What the origin's refs mean for this installation: ``(available, status, reason)``."""
    tags = _release_tags(refs)
    if tags:
        version, tag, commit = tags[-1]
        if commit in failed or tag in failed:
            return None, STATUS_UP_TO_DATE, (
                f"{tag} was installed once and rolled back, so it is not offered again automatically."
            )
        current = parse_version(installed)
        if current is not None and version.key() <= current.key():
            return None, STATUS_UP_TO_DATE, f"{tag} is the newest release tag and it is what is installed."
        if current is None:
            return None, STATUS_UP_TO_DATE, (
                f"the installed version {installed!r} cannot be ordered against {tag}, so no update is offered."
            )
        return _available_document(version.text, tag, commit), STATUS_AVAILABLE, f"{tag} is newer than {installed}."
    heads = _heads(refs)
    branch = _choose_branch(source, heads)
    if branch is None:
        return None, STATUS_ERROR, "the origin publishes neither a release tag nor a branch to follow."
    if branch not in heads:
        return None, STATUS_ERROR, f"the origin no longer has the branch {branch!r}."
    head = heads[branch]
    if head in failed:
        return None, STATUS_UP_TO_DATE, (
            f"the newest commit of {branch} was installed once and rolled back, so it is not offered again "
            f"automatically."
        )
    if not source.commit:
        return None, STATUS_UP_TO_DATE, (
            f"the installed commit is not recorded, so the head of {branch} cannot be compared with it."
        )
    if head == source.commit:
        return None, STATUS_UP_TO_DATE, f"{branch} is at the installed commit."
    return _available_document(None, None, head), STATUS_AVAILABLE, (
        f"{branch} has moved from {source.commit[:12]} to {head[:12]}."
    )


# --- the lock -------------------------------------------------------------------------------------------------------

class UpdateLock:
    """The exclusive lock of one update, as an OS file lock on ``locks/update.lock``.

    The lock belongs to the process that is *doing* the work: the starter holds it while it plans, the helper holds it
    while it installs, and the operating system releases it when that process ends, however it ends. That is why
    :func:`finish_update` releases it by clearing the recorded owner rather than by unlocking a handle it does not
    own, and why a lock file left behind after a crash never blocks the next update.
    """

    def __init__(self, home: Path | str) -> None:
        self.path = lock_path(home)
        self.handle: Any = None
        self.held = False

    def acquire(self, *, owner: str | None = None) -> bool:
        """Take the lock without waiting; on success record who holds it."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.handle = open(self.path, "a+b")
        except OSError:
            return False
        try:
            if not osplatform.lock_exclusive(self.handle):
                self.handle.close()
                self.handle = None
                return False
        except osplatform.LockUnsupported:
            self.handle.close()
            self.handle = None
            return False
        self.held = True
        try:
            self.handle.seek(0)
            self.handle.truncate()
            self.handle.write(json.dumps({"pid": os.getpid(), "owner": owner or PROGRAM_NAME,
                                          "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
                              .encode("utf-8"))
            self.handle.flush()
        except OSError:
            pass
        return True

    def release(self) -> None:
        """Give the lock back and close the file, if this object holds it."""
        if self.handle is None:
            return
        try:
            if self.held:
                osplatform.unlock(self.handle)
        finally:
            self.held = False
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None

    def __enter__(self) -> "UpdateLock":
        if not self.acquire():
            raise RuntimeError(f"another update holds {self.path}")
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.release()


def lock_held(home: Path | str) -> bool:
    """Whether some process holds ``locks/update.lock`` right now.

    A probe, not a claim: the lock is taken and given back at once, so a stale file without a holder answers ``False``
    — which is what makes a crashed update never block the next one.
    """
    target = lock_path(home)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        handle = open(target, "a+b")
    except OSError:
        return False
    try:
        if not osplatform.lock_exclusive(handle):
            return True
        osplatform.unlock(handle)
        return False
    except osplatform.LockUnsupported:
        return False
    finally:
        handle.close()


def release_lock(home: Path | str) -> bool:
    """Clear the lock file when nobody holds it; answer whether it is free.

    A process cannot unlock another process's OS lock, so this clears the recorded owner (the pid and the time) only
    when the lock is not held. The file itself stays: deleting a file another process holds open would give the next
    caller a different file, and two "holders" of the same lock.
    """
    if lock_held(home):
        return False
    try:
        lock_path(home).write_text("", encoding="utf-8")
    except OSError:
        return True
    return True


# --- the engine's state ---------------------------------------------------------------------------------------------

def read_engine_state(home: Path | str) -> dict[str, Any]:
    """``engine.json`` as a document, or ``{}``.

    The Engine's own module (``engine.runner``) has the same reader; this copy keeps ``updates`` free of the Engine's
    import graph, which the helper needs: it starts the Engine, but it must not import the package it replaces.
    """
    return _read_json(paths.engine_state_path(Path(home)))


def live_engine(home: Path | str) -> dict[str, Any] | None:
    """``engine.json`` when it names a process that is still running, else ``None``."""
    info = read_engine_state(home)
    if not info:
        return None
    try:
        pid = int(info.get("pid") or 0)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    current = osplatform.process_start(pid)
    if current is None:
        return None
    try:
        recorded = int(info["process_start"]) if info.get("process_start") is not None else None
    except (TypeError, ValueError):
        recorded = None
    if recorded not in (None, 0) and current not in (0, recorded):
        return None
    return info


# --- the blockers ---------------------------------------------------------------------------------------------------

def _running_jobs(db_path: Path) -> tuple[int, list[str]]:
    """How many jobs run right now, and a short name for each of the first three."""
    path = Path(db_path)
    if not path.is_file():
        return 0, []
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return 0, []
    try:
        rows = conn.execute(
            "SELECT job_id, kind FROM engine_jobs WHERE state='RUNNING' ORDER BY started_at ASC, rowid ASC"
        ).fetchall()
    except sqlite3.Error:
        return 0, []
    finally:
        conn.close()
    names = [f"{str(row[1] or 'job')} {str(row[0] or '')}".strip() for row in rows[:3]]
    return len(rows), names


def _installer_problem(
    source: InstallSource,
    *,
    which: Callable[[str], str | None],
    env_python: str | None,
) -> str | None:
    """Why the tools that install the program cannot be run here, or ``None``."""
    if source.kind in (KIND_CHECKOUT, KIND_CLONE):
        if not which("git"):
            return ("git was not found on PATH, so the checkout cannot be updated." if source.kind == KIND_CHECKOUT
                    else "git was not found on PATH, so this copy cannot be updated.")
        if source.kind == KIND_CLONE:
            # A copy is installed again with pip, in the environment it lives in.
            python = env_python or sys.executable
            if not Path(python).is_file():
                return f"the environment's Python ({python}) is gone, so pip cannot be run in it."
        return None
    if source.kind == KIND_UV:
        return None if which("uv") else "uv was not found on PATH, so the installation cannot be updated."
    if source.kind == KIND_PIPX:
        return None if which("pipx") else "pipx was not found on PATH, so the installation cannot be updated."
    if source.kind == KIND_PIP:
        python = env_python or sys.executable
        if not Path(python).is_file():
            return f"the environment's Python ({python}) is gone, so pip cannot be run in it."
        return None
    return "the installation names no origin, so there is nothing to update."


# The folder names a virtual environment inside a checkout has: the README creates `<checkout>/.venv`, and a
# contributor may keep one of the others there.
_VENV_FOLDERS: frozenset[str] = frozenset({".venv", "venv", ".virtualenv", "virtualenv"})


def _status_blockers(text: str) -> list[str]:
    """What ``git status --porcelain`` answered means for an update, as plain sentences.

    Work git tracks is the owner's work: uncommitted changes are a blocker, never a stash. An untracked file is not
    in the way of ``git fetch``, ``git merge --ff-only`` or ``git reset --keep``, so it is left alone — except a
    virtual environment inside the checkout, which is named for what it is: an update of a copy installs into it, and
    thousands of files that ``.gitignore`` does not cover would otherwise be reported (or silently mixed in) as the
    owner's work. The README's `<checkout>/.venv` is covered by `.gitignore` and never reaches this answer at all.
    """
    dirty: list[str] = []
    environment: str | None = None
    for line in str(text or "").splitlines():
        entry = line.rstrip()
        if len(entry) < 3:
            continue
        code, path = entry[:2], entry[3:].strip().strip('"')
        if code == "??":
            name = path.split("/")[0].lower()
            if environment is None and name in _VENV_FOLDERS:
                environment = name
            continue
        if path:
            dirty.append(path)
    reasons: list[str] = []
    if dirty:
        reasons.append("the checkout has uncommitted changes, which an update never touches.")
    if environment is not None:
        reasons.append(f"the checkout contains a virtual environment ({environment}) that .gitignore does not "
                       f"ignore: add it to .gitignore first, so the environment is never taken for your work.")
    return reasons


def _git_blockers(source: InstallSource, *, run: Runner | None) -> list[str]:
    """Why this work tree cannot be moved forward now, from git's own answer inside it."""
    if not source.path:
        return ["the checkout's path is not known."]
    reasons: list[str] = []
    runner = run or _default_run
    env = _git_environment()

    def git(*args: str) -> Any:
        return runner(["git", *args], cwd=source.path, timeout=CHECK_TIMEOUT_SECONDS, env=env)

    try:
        status = git("status", "--porcelain", "--untracked-files=normal")
        if _exit_code(status) != 0:
            reasons.append(f"git could not read the checkout's status: {_result_text(status) or 'unknown error'}.")
        else:
            reasons.extend(_status_blockers(str(getattr(status, "stdout", "") or "")))
        branch = git("symbolic-ref", "-q", "--short", "HEAD")
        current = str(getattr(branch, "stdout", "") or "").strip() if _exit_code(branch) == 0 else ""
        recorded = _checkout_default_branch(source)
        if current and recorded and current != recorded:
            reasons.append(f"the checkout is on {current!r}, not on the remote's default branch {recorded!r}.")
    except (OSError, ValueError) as exc:
        reasons.append(f"git could not be run in the checkout: {exc}")
    return reasons


def _fast_forward_blocker(source: InstallSource, target: str | None, *, run: Runner | None) -> str | None:
    """Whether the checkout can fast-forward to ``target`` at all: a target that is not a descendant cannot."""
    if not source.path or not target:
        return None
    runner = run or _default_run
    try:
        completed = runner(["git", "merge-base", "--is-ancestor", "HEAD", target], cwd=source.path,
                           timeout=CHECK_TIMEOUT_SECONDS, env=_git_environment())
    except (OSError, ValueError):
        return None  # the target is not known locally yet: `git fetch` is part of the update itself
    code = _exit_code(completed)
    if code == 0:
        return None
    if code == 1:
        return (f"the checkout cannot fast-forward to {target[:12]}: it has commits of its own, which an update "
                f"never rewrites.")
    return None


def blockers(
    home: Path | str,
    db: Path | str,
    source: InstallSource,
    *,
    run: Runner | None = None,
    state: Mapping[str, Any] | None = None,
    which: Callable[[str], str | None] | None = None,
    env_python: str | None = None,
) -> list[str]:
    """Why an update cannot start *now*, as plain sentences; an empty list means it may start (ADR 0025 §5).

    The questions, in the order an owner would ask them:

    - Is another update running? (the lock, and a ``pending`` update in ``update-state.json`` whose helper is alive)
    - Is a job RUNNING? An update stops the Engine, and a job that is halfway through an audit or a fix is not
      interrupted for an installation the owner can do a minute later.
    - Is the tool that installed the program still there? (``uv``, ``pipx``, ``git``, or the environment's Python)
    - For a checkout — and for a copy installed from one, which is moved through the same folder: does it have local
      changes, is it on another branch than its remote's default, and can it fast-forward at all? An update never
      stashes and never rewrites a branch, and a virtual environment inside it that `.gitignore` does not cover is
      named as the blocker it is.
    - Was this exact version rolled back before? Then it is not offered again automatically.

    The wording is what a card or an alert shows; nothing here starts a process other than ``git``, and nothing here
    changes anything.
    """
    home_path = Path(home)
    document = dict(state) if state is not None else read_state(home_path)
    answers: list[str] = []
    if lock_held(home_path):
        answers.append("another update is running.")
    pending = document.get("pending") if isinstance(document.get("pending"), Mapping) else None
    if pending:
        helper_pid = pending.get("helper_pid")
        try:
            alive = int(helper_pid or 0) > 0 and osplatform.process_start(int(helper_pid)) is not None
        except (TypeError, ValueError):
            alive = False
        if alive:
            answers.append(f"the update {pending.get('id')} is still running.")
    count, names = _running_jobs(Path(db))
    if count:
        answers.append(f"{count} job(s) are running ({', '.join(names)}), and an update stops the Engine first.")
    problem = _installer_problem(source, which=which or shutil.which, env_python=env_python)
    if problem:
        answers.append(problem)
    if _work_tree_path(source) is not None:
        answers.extend(_git_blockers(source, run=run))
        available = document.get("available") if isinstance(document.get("available"), Mapping) else None
        target = str(available.get("commit") or "") if available else ""
        problem = _fast_forward_blocker(source, target or None, run=run)
        if problem:
            answers.append(problem)
    available = document.get("available") if isinstance(document.get("available"), Mapping) else None
    if available:
        failed = {str(item) for item in (document.get("failed") or [])}
        if str(available.get("commit") or "") in failed or str(available.get("tag") or "") in failed:
            answers.append("this version was installed once and rolled back, so it is not offered again "
                           "automatically.")
    return answers


# --- the plan -------------------------------------------------------------------------------------------------------

def _python_series() -> str:
    """The interpreter's series, as ``uv --python`` wants it (``3.11``)."""
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def _git_url(source: InstallSource, revision: str | None) -> str:
    """``git+<url>@<revision>`` for an installer, without the credentials the source already lost."""
    base = str(source.url or "").strip()
    if base.lower().startswith("git+"):
        base = base[4:]
    return f"git+{base}@{revision}" if revision else f"git+{base}"


def _step(command: Sequence[str], *, cwd: Path | str | None = None,
          timeout: float | None = None) -> dict[str, Any]:
    """One command of a plan: what to run, where, and how long it may take."""
    return {
        "command": [str(part) for part in command],
        "cwd": None if cwd is None else str(cwd),
        "timeout": float(timeout if timeout is not None else INSTALL_TIMEOUT_SECONDS),
    }


def _pip_step(python: str, *arguments: str) -> dict[str, Any]:
    """One ``<env python> -m pip install ...`` step: the shape every pip install of this program has."""
    return _step([python, "-m", "pip", "install", *arguments])


def _install_folder(source: InstallSource) -> str:
    """The folder an installer copied the program from: what it was installed with, and what installs it again."""
    folder = str(source.path or "").strip()
    if not folder:
        raise UpdateConfigError("the folder this copy was installed from is not known, so it cannot be installed "
                                "again.")
    return folder


def install_steps(
    source: InstallSource,
    target: Mapping[str, Any],
    *,
    env_python: str | None = None,
    branch: str | None = None,
) -> list[dict[str, Any]]:
    """The commands that install the target, per kind (see the table in the module docstring).

    The uv forward step is ``uv tool upgrade agi-maestro --reinstall`` and not ``uv tool install --force
    git+<url>@<commit>``: the second one writes the commit into ``uv-receipt.toml`` as the requirement, and a pinned
    requirement is one a later ``uv tool upgrade`` cannot move — the pin would stick, and the *next* update would find
    nothing to do. ``--reinstall`` re-resolves the requirement uv recorded (the branch, since a tag or a commit
    install is ``PINNED`` and never updated), installs its newest commit, and leaves the receipt unpinned. The exact
    commit is what the rollback uses, and what the forward step uses in the one case where the receipt is *already*
    pinned — after an earlier rollback, where only an explicit install can move it again: that install names the
    branch, so the receipt is a branch again and the update after it can move it by itself.

    For pip the same reasoning keeps the branch in the URL: a ``git+<url>@<commit>`` requirement becomes
    ``requested_revision`` in ``direct_url.json``, the next check would call the install pinned, and the updates would
    stop. pipx has that same shape, so a *pinned* pipx install is moved with ``pipx install --force`` of the branch
    and a plain one with ``pipx upgrade``, which re-resolves the requirement pipx recorded. A checkout is fetched and
    fast-forwarded, and its rollback is ``git reset --keep``, which keeps uncommitted work. A copy installed from a
    clone is that same fetch and fast-forward, followed by installing the folder again in its own environment: the two
    kinds share the Git steps, and the pip step is the one every pip install uses.
    """
    python = env_python or sys.executable
    if source.kind == KIND_UV:
        requested = str(source.requested or "").strip()
        keep = str(branch or "").strip() or (requested if requested and not is_pinned(requested) else "")
        if keep and not source.pinned:
            return [_step(["uv", "tool", "upgrade", DISTRIBUTION, "--reinstall"])]
        revision = keep or target.get("tag") or target.get("commit")
        return [_step(["uv", "tool", "install", "--force", "--python", _python_series(),
                       _git_url(source, revision)])]
    if source.kind == KIND_PIPX:
        if source.pinned:
            # A pinned pipx install keeps the requirement it was made with, so `pipx upgrade` would reinstall that
            # same spec forever: only an explicit install of the branch (or of the target's tag or commit) moves it.
            revision = branch or target.get("tag") or target.get("commit")
            return [_step(["pipx", "install", "--force", _git_url(source, revision)])]
        return [_step(["pipx", "upgrade", DISTRIBUTION])]
    if source.kind == KIND_PIP:
        revision = branch or target.get("tag") or target.get("commit")
        return [_pip_step(python, "--upgrade", _git_url(source, revision))]
    if source.kind in (KIND_CHECKOUT, KIND_CLONE):
        target_ref = str(target.get("commit") or "") or (f"origin/{branch}" if branch else "origin")
        steps = [
            _step(["git", "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*"], cwd=source.path),
            _step(["git", "merge", "--ff-only", "-q", target_ref], cwd=source.path),
        ]
        if source.kind == KIND_CLONE:
            steps.append(_pip_step(python, _install_folder(source)))
        return steps
    raise UpdateConfigError(f"no install command for an installation of kind {source.kind!r}.")


def rollback_steps(
    source: InstallSource,
    previous_commit: str | None,
    *,
    env_python: str | None = None,
) -> list[dict[str, Any]]:
    """The commands that put the old code back, per kind (see the table in the module docstring).

    A checkout and a copy of one are both moved back with ``git reset --keep``; a copy is then installed again from
    the folder it came from, because the files in the environment are what runs.
    """
    python = env_python or sys.executable
    commit = str(previous_commit or "").strip()
    if source.kind in (KIND_CHECKOUT, KIND_CLONE):
        if not commit:
            raise UpdateConfigError("the installed commit is not recorded, so the update cannot be rolled back.")
        # `--keep` and never `--hard`: the files the owner changed by hand stay as they are.
        steps = [_step(["git", "reset", "--keep", commit], cwd=source.path)]
        if source.kind == KIND_CLONE:
            steps.append(_pip_step(python, "--force-reinstall", "--no-deps", _install_folder(source)))
        return steps
    if not commit:
        raise UpdateConfigError("the installed commit is not recorded, so the update cannot be rolled back.")
    if source.kind == KIND_UV:
        return [_step(["uv", "tool", "install", "--force", "--python", _python_series(), _git_url(source, commit)])]
    if source.kind == KIND_PIPX:
        return [_step(["pipx", "install", "--force", _git_url(source, commit)])]
    if source.kind == KIND_PIP:
        return [_pip_step(python, "--force-reinstall", "--no-deps", _git_url(source, commit))]
    raise UpdateConfigError(f"no rollback command for an installation of kind {source.kind!r}.")


def verify_steps(*, env_python: str | None = None) -> list[dict[str, Any]]:
    """How a machine with no running Engine checks new code: ``--help``, an import, and ``integrity-check``."""
    python = env_python or sys.executable
    return [
        _step([python, *paths.MODULE_ARGS, "--help"], timeout=VERIFY_TIMEOUT_SECONDS),
        _step([python, "-P", "-c", "import agi_maestro"], timeout=VERIFY_TIMEOUT_SECONDS),
        _step([python, *paths.MODULE_ARGS, "integrity-check"], timeout=VERIFY_TIMEOUT_SECONDS),
    ]


def start_step(*, env_python: str | None = None, supervised: bool | None = None) -> dict[str, Any]:
    """How the Engine is started again: the way the autostart entry starts it, from the new environment.

    An Engine that a service manager owns is started by that manager (``systemctl --user start <unit>``,
    ``launchctl kickstart``): the plan asks ``osplatform`` for the exact command instead of spawning an unsupervised
    Engine beside the unit that is about to start it (ADR 0015 §1, §9). Anywhere else the command is the one the entry
    would run: this interpreter, the package as a module, ``engine start``.
    """
    python = env_python or sys.executable
    if supervised:
        from_manager = osplatform.autostart_start_command()
        if from_manager:
            return _step(from_manager, timeout=START_TIMEOUT_SECONDS)
    return _step([python, *paths.MODULE_ARGS, "engine", "start"], timeout=START_TIMEOUT_SECONDS)


def supervised_engine(home: Path | str) -> bool:
    """Whether a service manager owns the running Engine, from ``engine.json`` else the unit's own variable.

    ``engine.json`` is the answer when it is there: the Engine records the flag it started with, and the helper — a
    separate process — reads the same file. Without it (no Engine running) the variable the unit sets decides.
    """
    info = read_engine_state(Path(home))
    if info:
        return bool(info.get("supervised"))
    raw = str(os.environ.get(osplatform.SUPERVISED_ENV, "")).strip().lower()
    return raw in ("1", "true", "yes", "on")


def _schema_version(db_path: Path | str) -> int | None:
    """The database's ``user_version``, read without writing anything, or ``None`` when it cannot be read."""
    path = Path(db_path)
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    except (sqlite3.Error, TypeError, ValueError):
        return None
    finally:
        conn.close()


def _child_environment(home: Path, db: Path) -> dict[str, str]:
    """The variables that say where this installation is; nothing else of the environment is written to a plan file."""
    full = paths.child_environment(home=home, db=db)
    keep = {*paths.PROGRAM_ENV_NAMES, paths.PYTHONPATH}
    return {key: value for key, value in full.items() if key in keep}


def _base_interpreter() -> str:
    """The interpreter outside the environment, so the helper is not running from the files it replaces."""
    base = getattr(sys, "_base_executable", None)
    if base and Path(base).is_file():
        return str(base)
    return osplatform.console_python()


def _default_backup(db_path: Path, home: Path) -> dict[str, Any]:
    """The verified database backup an update takes first, from ``db.backup_and_verify``'s own document."""
    from agi_maestro import db as db_module

    if not Path(db_path).is_file():
        return {"path": None, "verified": False,
                "reason": "there is no database yet, so there is nothing to back up."}
    document = db_module.backup_and_verify(Path(db_path), backup_dir=paths.backups_dir(Path(home)) / "update")
    return {"path": document.get("backup_path"), "verified": bool(document.get("verified")), "reason": None}


def _new_update_id(moment: datetime) -> str:
    """A sortable, unique id: the moment and six random characters."""
    return f"{moment.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}"


def _target_document(state: Mapping[str, Any], target: str | None) -> dict[str, Any] | None:
    """The target to install: the available one, or the tag/commit the owner named."""
    available = state.get("available") if isinstance(state.get("available"), Mapping) else None
    if target is None:
        return dict(available) if available else None
    text = str(target).strip()
    if not text:
        return dict(available) if available else None
    if available and text in (str(available.get("tag") or ""), str(available.get("commit") or ""),
                              str(available.get("version") or "")):
        return dict(available)
    if _COMMIT_RE.match(text):
        return _available_document(None, None, text)
    return _available_document(None, text, None)


def start_update(
    home: Path | str,
    db: Path | str,
    *,
    target: str | None = None,
    spawn: Spawner | None = None,
    run: Runner | None = None,
    backup: Backup | None = None,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
    source: InstallSource | None = None,
    env_python: str | None = None,
    base_python: str | None = None,
    which: Callable[[str], str | None] | None = None,
    supervised: bool | None = None,
) -> dict[str, Any]:
    """Start one update in a detached helper and answer what the owner is shown (ADR 0025 §5).

    The order is the one the owner's data can survive: re-check, refuse while a blocker stands, take
    ``locks/update.lock``, make a *verified* database backup, write the plan, copy the helper beside it and start that
    copy with ``-I`` and the base interpreter. Nothing of the environment being replaced is in use when the helper
    replaces it, which is what makes a reinstall of the running program possible at all.

    With ``engine_running_before`` recorded, the helper knows what to restore: an Engine that was running is stopped
    and started again, and one that was not running is left stopped (and the new code is checked with ``--help``, an
    import and ``integrity-check`` instead).

    The answer is ``{status: STARTED, id, from, to, log_path, ...}``. A refused start answers ``BLOCKED`` with the
    blockers, or ``NOTHING_TO_DO`` when no newer version exists; in both cases nothing was written, installed or
    stopped. ``spawn``, ``run``, ``backup`` and ``now`` are the seams a test replaces; ``spawn`` receives the same
    keyword arguments as :func:`osplatform.spawn_detached`.
    """
    home_path = Path(home)
    database = Path(db)
    moment = _moment(now)
    chosen = source if source is not None else install_source()
    state = check(home_path, now=moment, run=run, config=config, source=chosen)
    python = env_python or sys.executable
    # A pin is the owner's word. The revision this updater installed itself is not one: `update-state.json` records it,
    # and such an installation keeps following its branch or release channel exactly as the check treats it.
    if state.get("status") == STATUS_PINNED or (chosen.pinned and not _follows_its_channel(chosen, state)):
        return {"status": STATUS_NOTHING_TO_DO, "reason": str(state.get("reason") or ""), "state": state}
    if state.get("status") in (STATUS_UNSUPPORTED, STATUS_OFF):
        reason = str(state.get("reason") or "")
        return {"status": STATUS_BLOCKED, "reason": reason, "blockers": [reason], "state": state}
    if state.get("status") == STATUS_ERROR and target is None:
        # The origin could not be asked, so nothing confirms that the version is still there. An explicit target is
        # the owner's own decision and may go ahead; an automatic one may not.
        reason = str(state.get("reason") or "the origin could not be asked.")
        return {"status": STATUS_BLOCKED, "reason": reason, "blockers": [reason], "state": state}
    to = _target_document(state, target)
    if to is None:
        return {"status": STATUS_NOTHING_TO_DO, "reason": "there is no newer version to install.", "state": state}
    reasons = blockers(home_path, database, chosen, run=run, state=state, env_python=python, which=which)
    if reasons:
        return {"status": STATUS_BLOCKED, "blockers": reasons, "reason": reasons[0], "state": state}
    lock = UpdateLock(home_path)
    if not lock.acquire(owner=f"update-start-{os.getpid()}"):
        reason = "another update is running."
        return {"status": STATUS_BLOCKED, "blockers": [reason], "reason": reason, "state": state}
    try:
        backup_document = (backup or _default_backup)(database, home_path)
        if not backup_document or not backup_document.get("verified"):
            reason = str((backup_document or {}).get("reason") or
                         "the database backup could not be verified, so nothing was installed.")
            return {"status": STATUS_BLOCKED, "blockers": [reason], "reason": reason, "state": state}
        update_id = _new_update_id(moment)
        installed = state.get("installed") if isinstance(state.get("installed"), Mapping) else {}
        from_document = {"version": installed.get("version"), "commit": installed.get("commit")}
        plan = _plan_document(
            update_id=update_id,
            moment=moment,
            home=home_path,
            database=database,
            source=chosen,
            from_document=from_document,
            to_document=to,
            head=live_engine(home_path),
            schema_version=_schema_version(database),
            backup=backup_document,
            python=python,
            base_python=base_python or _base_interpreter(),
            branch=_install_branch(chosen, state),
            # A supervised Engine is started by its manager, not by a detached `engine start` beside the unit that is
            # about to start it (ADR 0015 §1, §9). `None` reads `engine.json`, else the unit's own variable.
            supervised=supervised_engine(home_path) if supervised is None else bool(supervised),
        )
        try:
            _write_json(plan_path(home_path, update_id), plan)
            helper = helper_copy_path(home_path, update_id)
            shutil.copyfile(paths.bundled("update_helper.py"), helper)
        except OSError as exc:
            reason = f"the update plan could not be written: {_scrub_text(exc)}"
            return {"status": STATUS_BLOCKED, "blockers": [reason], "reason": reason, "state": state}
        pending: dict[str, Any] = {
            "id": update_id,
            "started_at": _iso(moment),
            "helper_pid": None,
            "log_path": plan["log_path"],
            "result_path": plan["result_path"],
            "from": from_document,
            "to": dict(to),
        }
        _write_json(state_path(home_path), {**state, "pending": pending})
        try:
            log_handle = open(plan["log_path"], "ab")
            try:
                command = [plan["python"]["base"], "-I", str(helper), str(plan_path(home_path, update_id))]
                proc = (spawn or osplatform.spawn_detached)(
                    command,
                    env=paths.child_environment(home=home_path, db=database),
                    stdout=log_handle,
                    log_path=Path(plan["log_path"]),
                    app_home=home_path,
                )
            finally:
                log_handle.close()
        except OSError as exc:
            _write_json(state_path(home_path), {**state, "pending": None})
            reason = f"the helper could not be started: {_scrub_text(exc)}"
            return {"status": STATUS_BLOCKED, "blockers": [reason], "reason": reason, "state": state}
        pid = getattr(proc, "pid", None)
        pending["helper_pid"] = int(pid) if pid else None
        _write_json(state_path(home_path), {**state, "pending": pending})
        return {
            "status": STATUS_STARTED,
            "id": update_id,
            "from": from_document,
            "to": dict(to),
            "log_path": plan["log_path"],
            "result_path": plan["result_path"],
            "plan_path": str(plan_path(home_path, update_id)),
            "backup": plan["backup"],
            "helper_pid": pending["helper_pid"],
            "engine_running_before": plan["engine_running_before"],
        }
    finally:
        lock.release()


def _plan_document(
    *,
    update_id: str,
    moment: datetime,
    home: Path,
    database: Path,
    source: InstallSource,
    from_document: Mapping[str, Any],
    to_document: Mapping[str, Any],
    head: Mapping[str, Any] | None,
    schema_version: int | None,
    backup: Mapping[str, Any],
    python: str,
    base_python: str,
    branch: str | None,
    supervised: bool = False,
) -> dict[str, Any]:
    """Everything the helper needs, written to ``plan-<id>.json`` before anything is installed.

    It holds no secret: the environment variables a child needs are the three that name the data directory and the
    import root, and the source's address has already lost its credentials.
    """
    return {
        "id": update_id,
        "created_at": _iso(moment),
        "home": str(home),
        "db": str(database),
        "source": source.as_document(),
        "from": dict(from_document),
        "to": dict(to_document),
        "install": install_steps(source, to_document, env_python=python, branch=branch),
        "rollback": rollback_steps(source, str(from_document.get("commit") or ""), env_python=python),
        "verify": verify_steps(env_python=python),
        "start": start_step(env_python=python, supervised=supervised),
        # The icon next to the clock is closed for the update. An Engine brings it back; without one, this does.
        "icon": _step([python, *paths.MODULE_ARGS, "tray"], timeout=START_TIMEOUT_SECONDS),
        "engine_running_before": head is not None,
        "engine_pid": int(head["pid"]) if head and head.get("pid") is not None else None,
        "engine_version": str(head.get("version") or "") if head else None,
        "backup": {"path": backup.get("path"), "verified": bool(backup.get("verified"))},
        "schema_version": schema_version,
        "env": _child_environment(home, database),
        "log_path": str(helper_log_path(home, update_id)),
        "result_path": str(result_path(home, update_id)),
        "stop_file": str(paths.engine_stop_path(home)),
        "engine_state": str(paths.engine_state_path(home)),
        "python": {"env": python, "base": base_python},
        "timeouts": {
            "stop": STOP_TIMEOUT_SECONDS,
            "start": START_TIMEOUT_SECONDS,
            "install": INSTALL_TIMEOUT_SECONDS,
            "rollback": INSTALL_TIMEOUT_SECONDS,
            "verify": VERIFY_TIMEOUT_SECONDS,
        },
    }


# --- reading the result ---------------------------------------------------------------------------------------------

def _helper_alive(pending: Mapping[str, Any]) -> bool:
    """Whether the helper the pending update names is still running."""
    try:
        pid = int(pending.get("helper_pid") or 0)
    except (TypeError, ValueError):
        return False
    return pid > 0 and osplatform.process_start(pid) is not None


def _pending_age(pending: Mapping[str, Any], moment: datetime) -> float:
    """How many seconds ago the pending update started (0 when the time cannot be read)."""
    try:
        started = datetime.fromisoformat(str(pending.get("started_at") or ""))
    except (TypeError, ValueError):
        return 0.0
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return (moment - started).total_seconds()


def _result_sentence(status: str, from_version: Any, to_version: Any) -> str:
    """One sentence for the owner, the one the caller shows once."""
    if status == RESULT_DONE:
        return f"The update to {to_version or 'the new build'} is installed and running."
    if status == RESULT_ROLLED_BACK:
        return (f"The update to {to_version or 'the new build'} failed, so {from_version or 'the previous build'} "
                f"is installed again.")
    return f"The update to {to_version or 'the new build'} did not finish."


def finish_update(home: Path | str, *, now: Any = None) -> dict[str, Any] | None:
    """Read the helper's result once, fold it into ``update-state.json`` and release the lock (ADR 0025 §5).

    It answers ``None`` while the helper is still working, and otherwise one document — ``id``, ``status``,
    ``reason``, ``from``, ``to``, ``last_result``, ``text`` — for the caller to show once (an alert, a card, a line in
    the journal). The state file keeps ``last_result``, so a later reader still knows what happened, and every commit
    whose installation was rolled back joins ``failed``: the same version is not tried again automatically. It also
    records ``own_revision``, the revision this updater installed itself — the target's tag for a forward install, the
    previous commit for a rollback — so that the next check does not read its own install as the owner's pin.

    A helper that died before writing its final result is ``FAILED``: either its process is gone, or it has been
    silent for fifteen minutes. The lock is released in both cases, because the lock belongs to a process and the
    process is gone; :func:`release_lock` clears the recorded owner only when nothing holds the file.
    """
    moment = _moment(now)
    home_path = Path(home)
    state = read_state(home_path)
    pending = state.get("pending") if isinstance(state.get("pending"), Mapping) else None
    if not pending:
        return None
    update_id = str(pending.get("id") or "")
    result = _read_json(Path(str(pending.get("result_path") or result_path(home_path, update_id))))
    final = str(result.get("status") or "") in (RESULT_DONE, RESULT_ROLLED_BACK, RESULT_FAILED)
    if not final:
        # The helper writes its progress after every step, so a result file alone is not an end: only a final status
        # is. A helper that is gone, or that has been silent for fifteen minutes, is the end too.
        stale = _pending_age(pending, moment) >= HELPER_STALE_SECONDS
        if _helper_alive(pending) and not stale:
            return None
        result = {
            "id": update_id,
            "status": RESULT_FAILED,
            "reason": "the helper ended without a result, so the update's outcome is unknown.",
            "install_began": True,
        }
    status = str(result.get("status") or RESULT_FAILED)
    failed = [str(item) for item in (state.get("failed") or [])]
    target = pending.get("to") if isinstance(pending.get("to"), Mapping) else {}
    target_commit = str(target.get("commit") or "")
    if status == RESULT_ROLLED_BACK or (status == RESULT_FAILED and result.get("install_began")):
        # A download that did not reach the origin says nothing about the version: it is offered again.
        if target_commit and target_commit not in failed and not _looks_offline(str(result.get("reason") or "")):
            failed.append(target_commit)
    from_document = pending.get("from") if isinstance(pending.get("from"), Mapping) else {}
    last_result = {
        "id": update_id,
        "status": status,
        "reason": _scrub_text(result.get("reason") or ""),
        "at": _iso(moment),
        "from": dict(from_document),
        "to": dict(target),
        "backup": result.get("backup"),
        "log_path": pending.get("log_path"),
    }
    # The revision this updater installed itself. An installer records whatever revision its URL asked for, so the
    # tag a forward install named, and the commit a rollback put back, are what the next check would otherwise read as
    # the owner's pin; recording them is what keeps such an installation following its branch or release channel.
    if status == RESULT_DONE:
        own_revision = str(target.get("tag") or target.get("commit") or "").strip()
    elif status == RESULT_ROLLED_BACK or result.get("install_began"):
        own_revision = str(from_document.get("commit") or "").strip()
    else:
        own_revision = str(state.get("own_revision") or "").strip()
    released = release_lock(home_path)
    document = {**state, "failed": failed, "last_result": last_result, "pending": None,
                "own_revision": own_revision or None}
    try:
        _write_json(state_path(home_path), document)
    except OSError:
        pass
    return {
        "id": update_id,
        "status": status,
        "reason": last_result["reason"],
        "from": dict(from_document),
        "to": dict(target),
        "last_result": last_result,
        "lock_released": released,
        "text": _result_sentence(status, from_document.get("version"), target.get("version")),
    }


# --- what a caller shows --------------------------------------------------------------------------------------------

def summary(document: Mapping[str, Any] | None) -> dict[str, Any]:
    """The few fields a card, an alert or ``updates status`` shows, from a state or a :func:`check` document."""
    data = dict(document or {})
    source = data.get("source") if isinstance(data.get("source"), Mapping) else {}
    installed = data.get("installed") if isinstance(data.get("installed"), Mapping) else {}
    available = data.get("available") if isinstance(data.get("available"), Mapping) else None
    pending = data.get("pending") if isinstance(data.get("pending"), Mapping) else None
    last_result = data.get("last_result") if isinstance(data.get("last_result"), Mapping) else None
    return {
        "status": data.get("status"),
        "reason": data.get("reason"),
        "checked_at": data.get("checked_at"),
        "installed_version": installed.get("version"),
        "installed_commit": (installed.get("commit") or "")[:12] or None,
        "available_version": (available or {}).get("version"),
        "available_tag": (available or {}).get("tag"),
        "available_commit": ((available or {}).get("commit") or "")[:12] or None,
        "kind": source.get("kind"),
        "origin": source.get("url"),
        "pending": pending.get("id") if pending else None,
        "last_result": last_result.get("status") if last_result else None,
    }
