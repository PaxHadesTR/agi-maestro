"""Every default location of AGI Maestro, and its configuration file (ADR 0004).

Only this module computes default paths. Other code receives explicit paths or asks this module; a test fails if
another module reads an environment variable, ``__file__`` or the home directory to find a path.

Defaults (overridable with the environment variables named below):

| What           | Windows                              | Linux / macOS                                        |
|----------------|--------------------------------------|------------------------------------------------------|
| data directory | %LOCALAPPDATA%\\agi-maestro          | $XDG_DATA_HOME/agi-maestro (~/.local/share/...)      |
| config file    | %APPDATA%\\agi-maestro\\config.toml  | $XDG_CONFIG_HOME/agi-maestro/config.toml (~/.config) |

The data directory has a fixed layout: database/, logs/, reports/, worktrees/, locks/, backups/, cache/,
checkpoints/, quarantine/, runtime-contexts/ and ollama/ (the local embedding runtime's user-local install,
ADR 0016 §4).
"""

from __future__ import annotations

import os
import sys
import tomllib
from collections import ChainMap
from pathlib import Path
from typing import Any, Mapping

APP_NAME = "agi-maestro"
DB_FILENAME = "agi-maestro.db"
LEARNED_SETTINGS_FILENAME = "learned-settings.json"

ENV_HOME = "AGI_MAESTRO_HOME"
ENV_DB = "AGI_MAESTRO_DB"  # a database outside the data directory (tests, imports)
ENV_CONFIG = "AGI_MAESTRO_CONFIG"
ENV_GEMINI_HOME = "AGI_MAESTRO_GEMINI_HOME"  # Antigravity / agy files (~/.gemini)
ENV_VIBE_HOME = "AGI_MAESTRO_VIBE_HOME"  # Mistral Vibe files (~/.vibe)
ENV_CODEX_HOME = "AGI_MAESTRO_CODEX_HOME"  # Codex CLI files (~/.codex)


# --- the program's own environment (ADR 0026 §1) ---------------------------------------------------------------------
#
# These variables say where THIS installation lives. The program's own children need them; a process of somebody else
# must not see them. An agent CLI starts the MCP servers of its own configuration, and one of them may be ANOTHER
# installation of this program: it inherited AGI_MAESTRO_DB and AGI_MAESTRO_CONFIG, opened this installation's
# database with its own, newer code and upgraded the schema under the older Engine (found on 2026-12-24). A project's
# own test run inherited the program's import path the same way. So the entry point takes them out of the process
# environment, `paths` keeps answering from the copy, and only `child_environment` hands them on.
PYTHONPATH = "PYTHONPATH"
PROGRAM_ENV_NAMES: tuple[str, ...] = (ENV_HOME, ENV_DB, ENV_CONFIG)
_ADOPTED: dict[str, str] = {}


def adopt_environment() -> None:
    """Take the program's own variables out of ``os.environ``; ``paths`` answers from the copy from here on.

    The entry point calls it once, after the CLI computed its paths. Every process the program starts afterwards
    inherits a clean environment, except its own children, which get the variables from :func:`child_environment`.
    ``PYTHONPATH`` loses only the entry that points at this package; the user's own entries stay where they are.
    """
    for name in PROGRAM_ENV_NAMES:
        value = os.environ.pop(name, None)
        if value:
            _ADOPTED[name] = value
    search = os.environ.get(PYTHONPATH)
    if not search:
        return
    root = os.path.normcase(str(import_root()))
    entries = [part for part in search.split(os.pathsep) if part]
    foreign = [part for part in entries if os.path.normcase(os.path.abspath(part)) != root]
    if len(foreign) == len(entries):
        return
    _ADOPTED[PYTHONPATH] = search
    if foreign:
        os.environ[PYTHONPATH] = os.pathsep.join(foreign)
    else:
        del os.environ[PYTHONPATH]


def program_environment() -> dict[str, str]:
    """The environment this process was started with: the inherited one plus what :func:`adopt_environment` took out.

    For a child that works on this installation (the Engine, a job, the advisor's CLI) and for the entries that start
    the program at login. Nothing else gets it.
    """
    env = dict(os.environ)
    for name, value in _ADOPTED.items():
        if name == PYTHONPATH or name not in env:
            env[name] = value
    return env


def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    if env is not None:
        return env
    return ChainMap(os.environ, _ADOPTED) if _ADOPTED else os.environ


def _is_windows() -> bool:
    from agi_maestro import osplatform

    return osplatform.IS_WINDOWS


def _is_macos() -> bool:
    from agi_maestro import osplatform

    return osplatform.IS_MACOS


def user_home(env: Mapping[str, str] | None = None) -> Path:
    """The user's home directory (HOME / USERPROFILE), without touching the file system."""
    e = _env(env)
    for key in (("USERPROFILE", "HOME") if _is_windows() else ("HOME",)):
        if e.get(key):
            return Path(e[key])
    return Path.home()


def _data_root(env: Mapping[str, str] | None = None) -> Path:
    e = _env(env)
    if _is_windows():
        return Path(e["LOCALAPPDATA"]) if e.get("LOCALAPPDATA") else user_home(e) / "AppData" / "Local"
    return Path(e["XDG_DATA_HOME"]) if e.get("XDG_DATA_HOME") else user_home(e) / ".local" / "share"


def _config_root(env: Mapping[str, str] | None = None) -> Path:
    e = _env(env)
    if _is_windows():
        return Path(e["APPDATA"]) if e.get("APPDATA") else user_home(e) / "AppData" / "Roaming"
    return Path(e["XDG_CONFIG_HOME"]) if e.get("XDG_CONFIG_HOME") else user_home(e) / ".config"


def default_app_home(env: Mapping[str, str] | None = None) -> Path:
    """The platform's default data directory, ignoring ``AGI_MAESTRO_HOME``."""
    return (_data_root(_env(env)) / APP_NAME).resolve()


def app_home(env: Mapping[str, str] | None = None) -> Path:
    """The data directory (AGI_MAESTRO_HOME, else the platform default)."""
    e = _env(env)
    return (Path(e[ENV_HOME]) if e.get(ENV_HOME) else _data_root(e) / APP_NAME).resolve()


def database_path(home: Path | None = None, env: Mapping[str, str] | None = None) -> Path:
    """The database file (AGI_MAESTRO_DB, else <data directory>/database/agi-maestro.db)."""
    e = _env(env)
    if e.get(ENV_DB):
        return Path(e[ENV_DB]).resolve()
    return (home or app_home(e)) / "database" / DB_FILENAME


def config_path(env: Mapping[str, str] | None = None) -> Path:
    """The configuration file (AGI_MAESTRO_CONFIG, else the platform default). It may not exist."""
    e = _env(env)
    return (Path(e[ENV_CONFIG]) if e.get(ENV_CONFIG) else _config_root(e) / APP_NAME / "config.toml").resolve()


def secrets_path(env: Mapping[str, str] | None = None) -> Path:
    """The secrets file, next to the configuration file (ADR 0015 §6, §10b).

    It holds the notification webhook's address and format, and nothing else: the address is a secret the user gives
    on purpose, so it never goes into ``config.toml``. The file is written readable by the user only
    (``osplatform.restrict_to_user``) and is never read by MCP or the HTTP API.
    """
    return config_path(env).parent / "secrets.toml"


def logs_dir(home: Path) -> Path:
    return home / "logs"


def events_log(home: Path) -> Path:
    """The JSONL event log next to the database events."""
    return logs_dir(home) / "audit-events.jsonl"


def reports_dir(home: Path) -> Path:
    return home / "reports"


def worktrees_dir(home: Path) -> Path:
    return home / "worktrees"


def checkpoints_dir(home: Path) -> Path:
    """The per-finding file snapshots of the executions, ``<home>/checkpoints/<exec_id>/<checkpoint_id>/files/``.

    One directory per execution (``executor.create_finding_checkpoint``), removed when the execution is finalized,
    and swept by the retention pass when a crash left it behind. It is never a place the program reads a worktree
    from: a restore reads the manifest, and the folder is a throw-away copy of files.
    """
    return home / "checkpoints"


def locks_dir(home: Path) -> Path:
    return home / "locks"


def backups_dir(home: Path) -> Path:
    return home / "backups"


def quarantine_dir(home: Path) -> Path:
    """The quarantine bundles of failed execution worktrees (ADR 0015 §7).

    One directory per bundle (``QUAR-<exec_id>-<hex>``, holding ``diagnostic.patch`` and ``quarantine.json``), plus
    ``stale-executions/`` for the patches a stale execution left behind. The retention pass deletes a bundle older
    than ``[retention] quarantine_days`` and never follows a link out of this directory.
    """
    return home / "quarantine"


def cache_dir(home: Path) -> Path:
    return home / "cache"


def assets_dir(home: Path) -> Path:
    """The pinned tool assets, one directory per ``<name>-<version>`` (ADR 0017 §2).

    ``<home>/cache/assets/<name>-<version>/`` holds the file a ``tools pull --tool <tool>`` downloaded and verified:
    ``axe.min.js`` for the browser's accessibility engine, and the wheels the browser's Python library comes from.
    The directory is exempt from retention: it is a download the owner consented to, not a record of a run.
    """
    return cache_dir(home) / "assets"


def advisor_dir(home: Path) -> Path:
    """The advisor's own directory in the data directory (ADR 0019 §3.2).

    It holds one working directory per acting panel turn, and nothing else: the folders the owner lists in
    ``[advisor] workspace`` are the advisor's extra directories, never its working directory.
    """
    return home / "advisor"


def advisor_turns_dir(home: Path) -> Path:
    """The folder one working directory per acting panel turn lives in (ADR 0019 §3.2)."""
    return advisor_dir(home) / "turns"


def advisor_turn_cwd(home: Path, turn_id: str) -> Path:
    """The working directory of one acting panel turn: ``<home>/advisor/turns/<turn_id>`` (ADR 0019 §3.2).

    A fresh folder per turn, created when the turn starts and removed when it ends, so nothing a turn writes — a
    ``CLAUDE.md`` the CLI would load from its own working directory, a build output, a scratch file — carries into the
    next one. The turn id is the folder's name, so two turns never share a directory.
    """
    return advisor_turns_dir(home) / str(turn_id)


def runtime_contexts_dir(home: Path) -> Path:
    """The exported snapshots of the runtime contexts (ADR 0017 §1).

    One directory per start, ``<home>/runtime-contexts/<context_id>/snapshot``: the export of the audited commit the
    sandbox mounts read-only. It is never the live working tree, and the sandbox deletes it on teardown; the reaper
    removes a directory whose context left no resource behind.
    """
    return home / "runtime-contexts"


def ollama_install_dir(env: Mapping[str, str] | None = None) -> Path:
    """The user-local directory a downloaded Ollama release archive is extracted into (ADR 0016 §4).

    ``~/.local/share/agi-maestro/ollama`` on Linux (``$XDG_DATA_HOME`` when it is set), and the same shape under
    ``%LOCALAPPDATA%`` on Windows: the data directory's own ``ollama/`` subdirectory, so ``AGI_MAESTRO_HOME`` moves it
    too. Only the Linux path uses it: Windows installs with winget or the official installer, and macOS with Homebrew
    or the official app.
    """
    return app_home(env) / "ollama"


def ollama_default_executables(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """The platform's default Ollama binary locations, tried after ``PATH`` (ADR 0016 §4)."""
    if _is_windows():
        return (_data_root(env) / "Programs" / "Ollama" / "ollama.exe",)
    if _is_macos():
        return (
            Path("/Applications/Ollama.app/Contents/Resources/ollama"),
            Path("/opt/homebrew/bin/ollama"),
            Path("/usr/local/bin/ollama"),
        )
    return (
        Path("/usr/local/bin/ollama"),
        Path("/usr/bin/ollama"),
        ollama_install_dir(env) / "bin" / "ollama",
    )


def learned_settings_path(home: Path) -> Path:
    """The settings the program tuned for itself, in the data directory (ADR 0025 §2).

    ``learned-settings.json`` holds the values of the closed list of ``upkeep.learned``: the value, the reason, who
    decided it, the journal action that made it and when. :func:`load_config` lays them under ``config.toml`` and the
    program never edits the owner's file, so this is the one place a value the owner did not write can come from. It
    is read like any record (a broken one is ignored, never an error) and written atomically.
    """
    return home / LEARNED_SETTINGS_FILENAME


def engine_state_path(home: Path) -> Path:
    """The running Engine's state file, in the data directory (ADR 0015 §1, §10b).

    It holds the pid, the process start time, the version, the start time and the API port (null until the API
    exists), and nothing else: no token, no secret. The Engine writes it atomically and readable by the user only,
    and removes it on a clean exit; ``ensure_engine`` and ``engine status`` read it.
    """
    return home / "engine.json"


def engine_token_path(home: Path) -> Path:
    """The local HTTP API's bearer token, in the data directory (ADR 0015 §5, §10b).

    It holds ``agm_engine_`` followed by 32 random bytes in URL-safe base64, in plain text: a local client must
    present it, just as an MCP client's configuration holds its own token. The file is readable by the user only, and
    the running Engine reads it again on every request, so `engine rotate-token` applies at once.
    """
    return home / "engine-token"


def embeddings_key_path(home: Path, name: str) -> Path:
    """One remote embedding provider's API key, in the data directory (ADR 0021 §2).

    ``<home>/secrets/embeddings-<name>.key``: one file per provider, readable by the owner only, written the way the
    webhook's secret is written (``osplatform.restrict_to_user``, ``O_EXCL``, ``0o600``). The key is never part of
    ``config.toml``, never shown, never logged and never put in a card, an event or a report. The name is the
    provider's own, so two providers never share a file.
    """
    return home / "secrets" / f"embeddings-{name}.key"


def gui_password_path(home: Path) -> Path:
    """The GUI password's scrypt hash and salt, in the data directory (ADR 0018 §3).

    ``{"scheme": "scrypt", "n": 32768, "r": 8, "p": 1, "salt": hex, "hash": hex, "set_at": ISO}`` and nothing else:
    the password itself is never stored, never logged and never served. The file is readable by the user only, like
    ``engine-token``, and is treated as readable by a same-user process, so the password's own length is its defence.
    """
    return home / "gui-password.json"


def gui_lock_path(home: Path) -> Path:
    """The GUI's wrong-password counter and its lock, in the data directory (ADR 0018 §3).

    ``{"attempts": n, "locked_until": ISO or null, "updated_at": ISO}``: the counter lives here, so an Engine restart
    does not clear it. Five wrong passwords lock sign-in and decisions for fifteen minutes.
    """
    return home / "gui-lock.json"


def gui_setup_token_path(home: Path) -> Path:
    """The GUI's one-time setup token, in the data directory (ADR 0018 §1).

    ``agimaestro gui`` writes it when no password is set and prints it in the URL's fragment, so only the owner's own
    OS user — the one who can read this file — can set the first password. It is readable by the user only, like
    ``engine-token``, it is deleted when the password is set and by ``gui --reset-password``, and the API never serves
    it: ``GET /ui/api/state`` only says whether one is required.
    """
    return home / "gui-setup-token"


def gui_epoch_path(home: Path) -> Path:
    """The GUI's session epoch, in the data directory (ADR 0018 §1).

    One integer. Every session carries the epoch it was created under, and a session from an older epoch is invalid:
    ``agimaestro gui --logout-all`` and a password reset bump it, which ends every session at its next request.
    """
    return home / "gui-epoch"


def start_menu_programs_dir(env: Mapping[str, str] | None = None) -> Path:
    """The user's Start Menu Programs folder (Windows): where `engine install` puts the GUI's shortcut (ADR 0018 §1).

    ``%APPDATA%`` followed by ``Microsoft/Windows/Start Menu/Programs``, or the same shape under the user's home
    when ``APPDATA`` is not set. Only the Windows launcher uses it.
    """
    e = _env(env)
    if e.get("APPDATA"):
        return Path(e["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    return user_home(e) / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def startup_dir(env: Mapping[str, str] | None = None) -> Path:
    """The user's Startup folder (Windows): where an older version put the tray icon's shortcut (ADR 0026 §8).

    ``%APPDATA%`` followed by ``Microsoft/Windows/Start Menu/Programs/Startup``, or the same shape under the user's
    home when ``APPDATA`` is not set. Only the Windows tray launcher uses it.
    """
    e = _env(env)
    if e.get("APPDATA"):
        return Path(e["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    return user_home(e) / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def applications_dir(env: Mapping[str, str] | None = None) -> Path:
    """The user's application launchers directory (Linux): where `engine install` puts the GUI's entry (ADR 0018 §1).

    ``$XDG_DATA_HOME/applications``, or ``~/.local/share/applications`` when ``XDG_DATA_HOME`` is not set.
    """
    e = _env(env)
    root = Path(e["XDG_DATA_HOME"]) if e.get("XDG_DATA_HOME") else user_home(e) / ".local" / "share"
    return root / "applications"


def engine_stop_path(home: Path) -> Path:
    """The Engine's stop request, in the data directory (ADR 0015 §1).

    ``engine stop`` creates it; the Engine removes it, takes no new jobs, waits for its children and exits without
    killing them. Their leases expire, and the next Engine adopts or requeues them.
    """
    return home / "engine.stop"


def engine_restart_path(home: Path) -> Path:
    """The Engine's restart request, in the data directory (ADR 0015 §1, §9, ADR 0019 §2).

    ``engine.restart`` creates it; the Engine removes it, drains like a stop, and leaves so that it is started again:
    it exits 75 under a service manager, which restarts the unit, and a plain exit otherwise, where the detached
    helper ``agimaestro _restart`` runs ``engine start``. It is a separate file from ``engine.stop`` exactly because
    those two exits differ: a stop must leave the Engine stopped.
    """
    return home / "engine.restart"


def engine_lock_path(home: Path) -> Path:
    """The exclusive lock that makes one Engine per user (ADR 0015 §1).

    A second Engine cannot take it and exits at once with code 4. The lock is an OS file lock, so it is released
    when the process dies, however it dies.
    """
    return locks_dir(home) / "engine.lock"


def engine_logs_dir(home: Path) -> Path:
    """The Engine's own log directory: ``logs/engine/`` (ADR 0015 §2).

    One ``engine-<date>.log`` per day, one line per state change, and one ``job-<job_id>.log`` per job child (its
    stdout and stderr). No secret is ever written there.
    """
    return logs_dir(home) / "engine"


def tray_lock_path(home: Path) -> Path:
    """The exclusive lock that makes one tray icon per user (ADR 0022 §1).

    The icon is a process of its own, so a second `agimaestro tray` would show a second icon for the same Engine. The
    lock is an OS file lock, like the Engine's, so it is released when the process dies, however it dies.
    """
    return locks_dir(home) / "tray.lock"


def tray_state_path(home: Path) -> Path:
    """The tray icon's state file, in the data directory (ADR 0026 §8).

    Written atomically at the tray's start and kept on exit: it holds the pid, the process start time, the build id,
    the version and the start time. Its absence also tells the tray this is the very first run in this data directory.
    """
    return home / "tray.json"


def tray_stop_path(home: Path) -> Path:
    """The tray icon's stop request, in the data directory (ADR 0026 §8).

    ``stop_tray`` creates it when a tray holds ``locks/tray.lock``; the tray removes it and exits.
    """
    return home / "tray.stop"


def package_root() -> Path:
    """The installed program (the agi_maestro package): bundled prompts, fixtures. Not a data location."""
    return Path(__file__).resolve().parent


def import_root() -> Path:
    """The directory that contains the agi_maestro package (``src/`` of a checkout, or site-packages)."""
    return package_root().parent


def bundled(*parts: str) -> Path:
    """A file shipped with the program, e.g. ``bundled("prompts")``."""
    return package_root().joinpath(*parts)


# How the package runs as a module from a folder that is not ours. `python -m` alone puts the current folder first on
# the import path, so a project that has a `secrets.py` or a `json.py` in its root broke the program, or ran its own
# code inside it (found on 2026-12-24). `-P` (Python 3.11) leaves the current folder out.
MODULE_ARGS: tuple[str, ...] = ("-P", "-m", "agi_maestro")


def cli_command(*args: str) -> list[str]:
    """The command line that runs one CLI command in a new process. Stored commands never contain a source file
    path (ADR 0002): they run the package as a module (:data:`MODULE_ARGS`)."""
    return [sys.executable, *MODULE_ARGS, *args]


def child_environment(base: Mapping[str, str] | None = None, *, home: Path | None = None,
                      db: Path | None = None) -> dict[str, str]:
    """Environment for a child process of the program: the same data directory and database, and the package
    importable even when running from a source checkout (PYTHONPATH).

    ``AGI_MAESTRO_DB`` is set only for a database outside the data directory. The one inside it follows from
    ``AGI_MAESTRO_HOME``, and a variable that says nothing new is one more thing a grandchild could inherit.
    """
    env = program_environment() if base is None else dict(base)
    if home is not None:
        env[ENV_HOME] = str(home)
    if db is not None:
        own = home is not None and Path(db).resolve() == database_path(Path(home).resolve(), env={})
        if own:
            env.pop(ENV_DB, None)
        else:
            env[ENV_DB] = str(db)
    root = str(import_root())
    existing = [p for p in env.get(PYTHONPATH, "").split(os.pathsep) if p]
    if root not in existing:
        env[PYTHONPATH] = os.pathsep.join([root, *existing])
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def gemini_home(env: Mapping[str, str] | None = None) -> Path:
    """Antigravity's / agy's own directory (~/.gemini): skills, MCP config and conversation records. Used only by
    the Antigravity integration and the agy backend."""
    e = _env(env)
    return (Path(e[ENV_GEMINI_HOME]) if e.get(ENV_GEMINI_HOME) else user_home(e) / ".gemini").resolve()


def vibe_home(env: Mapping[str, str] | None = None) -> Path:
    """Mistral Vibe's own directory (~/.vibe): config.toml and sessions. Used only by the vibe backend."""
    e = _env(env)
    if e.get(ENV_VIBE_HOME):
        return Path(e[ENV_VIBE_HOME]).resolve()
    if e.get("VIBE_HOME"):
        return Path(e["VIBE_HOME"]).resolve()
    return (user_home(e) / ".vibe").resolve()


def vibe_home_overridden(env: Mapping[str, str] | None = None) -> bool:
    """Whether AGI_MAESTRO_VIBE_HOME names Vibe's directory: a child ``vibe`` must then be told the same directory
    with ``VIBE_HOME`` (a ``VIBE_HOME`` of the environment is inherited by the child anyway)."""
    return bool(_env(env).get(ENV_VIBE_HOME))


def codex_home(env: Mapping[str, str] | None = None) -> Path:
    """The Codex CLI's own directory (~/.codex): session records and credentials. Only its ``sessions`` directory is
    read; ``auth.json`` is never opened (ADR 0007 §6)."""
    e = _env(env)
    if e.get(ENV_CODEX_HOME):
        return Path(e[ENV_CODEX_HOME]).resolve()
    return (Path(e["CODEX_HOME"]) if e.get("CODEX_HOME") else user_home(e) / ".codex").resolve()


def codex_home_overridden(env: Mapping[str, str] | None = None) -> bool:
    """Whether AGI_MAESTRO_CODEX_HOME names the Codex home: a child ``codex`` must then be told the same directory
    with ``CODEX_HOME`` (a ``CODEX_HOME`` of the environment is inherited by the child anyway)."""
    return bool(_env(env).get(ENV_CODEX_HOME))


# --- configuration file --------------------------------------------------------------------------------------------

class ConfigError(ValueError):
    """The configuration file exists but cannot be read as TOML."""


def load_config(path: Path | None = None, *, home: Path | None = None) -> dict[str, Any]:
    """The parsed config.toml, or {} when the file does not exist.

    Without an explicit path this is the program's **effective** configuration: the values the program tuned for
    itself (``learned-settings.json`` in the data directory, ADR 0025 §2) lie under the file's. A key the owner wrote
    always wins, and a table the file has keeps its other keys; the program never writes ``config.toml``. So every
    reader of an ordinary setting sees a learned value without a change of its own. ``home`` is the data directory
    those learned values are read from — a caller that means a data directory other than the installation's own (the
    Engine's, when a second installation is served) names it; without it the platform's default is read.

    With an explicit path the file is answered alone. That is what makes the writers safe: :mod:`agi_maestro.config_edit`
    reads exactly the file it is about to replace, and ``model_pins`` never pins a value the program chose. The learned
    file is read through :func:`agi_maestro.upkeep.learned.load`, which is cached by the file's modification time, so a
    missing one costs one ``stat``.
    """
    p = path or config_path()
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        loaded: dict[str, Any] = {}
    except OSError as exc:  # a directory, no permission ...
        raise ConfigError(f"{p}: {exc}") from exc
    else:
        try:
            loaded = tomllib.loads(raw.decode("utf-8-sig"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{p}: {exc}") from exc
    return loaded if path is not None else _with_learned(loaded, home)


def _with_learned(config: dict[str, Any], home: Path | None = None) -> dict[str, Any]:
    """``config`` with the program's own tuned values under it, or ``config`` itself when there are none.

    The learned document is read here rather than imported at the top of the module: :mod:`agi_maestro.upkeep.learned`
    imports this module for the data directory, and a configuration read must never fail because the learned file, or
    a module that reads it, is broken.
    """
    try:
        from agi_maestro.upkeep import learned

        overrides = learned.values(home)
    except Exception:  # noqa: BLE001 - a learned file never breaks the configuration
        return config
    if not overrides:
        return config
    merged = dict(config)
    for dotted, value in overrides.items():
        segments = dotted.split(".")
        if not all(segments):
            continue
        *heads, leaf = segments
        node: Any = merged
        blocked = False
        for head in heads:
            if head not in node:
                node[head] = {}
            node = node[head]
            if not isinstance(node, dict):
                blocked = True  # the file holds something else where the table would be: the file wins
                break
        if not blocked and leaf not in node:
            node[leaf] = value
    return merged


_TRUE = ("1", "true", "on", "yes")
_FALSE = ("0", "false", "off", "no")


def setting_bool(
    env_name: str,
    config_keys: tuple[str, ...],
    default: bool,
    *,
    cli_value: bool | None = None,
    env: Mapping[str, str] | None = None,
    config: Mapping[str, Any] | None = None,
) -> bool:
    """A boolean setting with the precedence of ADR 0004: command-line option > environment variable > config.toml >
    built-in default. An environment value that is neither true nor false (e.g. "disable") means the default: it never
    falls through to the file, so a security switch cannot be turned on by a typo."""
    if cli_value is not None:
        return bool(cli_value)
    raw = _env(env).get(env_name)
    if raw is not None:
        val = raw.strip().lower()
        if val in _TRUE:
            return True
        if val in _FALSE:
            return False
        return default
    node: Any = load_config(config_path(env)) if config is None else config
    for key in config_keys:
        if not isinstance(node, Mapping) or key not in node:
            return default
        node = node[key]
    return node if isinstance(node, bool) else default
