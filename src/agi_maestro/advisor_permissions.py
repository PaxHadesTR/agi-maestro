"""The advisor's permission modes, its workspace and its permission cards (ADR 0019 §3, ADR 0020 §1-§5).

The GUI's advisor panel runs one turn at a time (ADR 0018 §4). In Read, today's turn is unchanged: the CLI reads
files and the program's own read tools and nothing else. In an acting mode the owner lets the advisor act on the
computer, and this module owns the things that bound it:

- **The modes** (:data:`MODES`): ``read``, ``manual``, ``auto`` and ``full`` (ADR 0020 §1). A backend offers the modes
  its installed CLI lists (:func:`offered_modes`), so a mode the CLI does not know is never offered and never run;
  Codex offers Read and Full only, and every other backend Read alone. ``auto_edits`` is gone: a configuration that
  names it is read as Auto (:data:`LEGACY_MODES`).
- **The workspace** (:func:`workspace_problems`): the folders the owner lists in ``[advisor] workspace``. They are
  absolute, they exist, and they are never the data directory, a folder inside it or a folder that contains it, the
  configuration directory (the same three ways), a filesystem root or the home folder itself. An acting turn with no
  folder is refused, and the refusal names the setting.
- **The locked actions** (:func:`locked_reason`): what Auto still asks for (ADR 0020 §2) — the program's own settings
  and data, anything outside the workspace folders, the computer's own settings and software, and git history that
  cannot be recovered. A file change is decided on its exact path; a command is decided on its text, which is why
  Auto is a convenience and not a lock.
- **The permission cards** (:func:`record_request`, :func:`wait_for_card`, :func:`answer_request`): the row the CLI's
  permission tool writes, the short wait for the owner's answer, and the answer itself. A card is answered once, and
  it waits for the owner until ``[advisor] card_expiry`` passes (``never`` by default). A card the owner did not
  answer in the short wait stays waiting while the advisor goes on working (ADR 0020 §3); allowing it later starts a
  continuation turn in the same conversation (:func:`continuation_prompt`).

Nothing here starts a CLI, a thread or a timer: the clock, the sleep and the poll interval are arguments, so a test
drives two minutes of waiting without waiting.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from agi_maestro import osplatform, paths

# The four modes of ADR 0020 §1, in the order the Settings screen shows them.
MODE_READ = "read"
MODE_MANUAL = "manual"
MODE_AUTO = "auto"
MODE_FULL = "full"
MODES: tuple[str, ...] = (MODE_READ, MODE_MANUAL, MODE_AUTO, MODE_FULL)
# The mode ADR 0020 §1 removed. A configuration that names it is read as Auto, and the Settings screen says so once.
MODE_AUTO_EDITS = "auto_edits"
LEGACY_MODES: dict[str, str] = {MODE_AUTO_EDITS: MODE_AUTO}
# Every mode but Read lets the advisor act, so every one of them needs the workspace and the elevation window.
ACTING_MODES: tuple[str, ...] = (MODE_MANUAL, MODE_AUTO, MODE_FULL)
# The acting modes that ask the owner with a card: the CLI's permission tool is attached in these two. Full asks
# nothing, and Read never acts.
CARD_MODES: tuple[str, ...] = (MODE_MANUAL, MODE_AUTO)
# The catalog keys the Settings screen shows next to each acting mode (ADR 0019 §3.5): the text lives in the GUI's
# i18n catalog, so the server answers the key and the screen says it in the owner's language.
WARNING_KEYS: dict[str, str] = {
    MODE_MANUAL: "advisor.modeWarning.manual",
    MODE_AUTO: "advisor.modeWarning.auto",
    MODE_FULL: "advisor.modeWarning.full",
}

# The MCP tool the CLI calls before it acts (ADR 0019 §3.3). It is the CLI's `--permission-prompt-tool`, so its full
# name is the MCP one: `mcp__<server>__agimaestro_permission_prompt`.
PERMISSION_TOOL_NAME = "agimaestro_permission_prompt"

# The statuses of one request, and the scopes an allow carries.
STATUS_WAITING = "waiting"
STATUS_ALLOWED = "allowed"
STATUS_DENIED = "denied"
STATUS_EXPIRED = "expired"
STATUSES: tuple[str, ...] = (STATUS_WAITING, STATUS_ALLOWED, STATUS_DENIED, STATUS_EXPIRED)
SCOPE_ONCE = "once"
SCOPE_TURN = "turn"
SCOPES: tuple[str, ...] = (SCOPE_ONCE, SCOPE_TURN)

# The three answers the owner gives a card.
DECISION_ALLOW_ONCE = "allow_once"
DECISION_ALLOW_TURN = "allow_turn"
DECISION_DENY = "deny"
DECISIONS: tuple[str, ...] = (DECISION_ALLOW_ONCE, DECISION_ALLOW_TURN, DECISION_DENY)

# How long the permission tool waits for the owner before it answers the CLI with a denial (ADR 0020 §3): two
# minutes. The card stays waiting, and the advisor goes on working without the action.
CARD_SHORT_WAIT_SECONDS = 2 * 60
# How many short waits one turn may spend (ADR 0020 §5): after the tenth card, a new card answers the CLI at once.
MAX_SHORT_WAITS_PER_TURN = 10
# How long a card waits for the owner before it closes expired (ADR 0020 §4): ``[advisor] card_expiry``, ``never`` by
# default, so a card waits until the owner answers it.
CARD_EXPIRY_NEVER = "never"
CARD_EXPIRY_CHOICES: tuple[str, ...] = ("10m", "1h", "24h", CARD_EXPIRY_NEVER)
DEFAULT_CARD_EXPIRY = CARD_EXPIRY_NEVER
_CARD_EXPIRY_SECONDS: dict[str, int | None] = {
    "10m": 10 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    CARD_EXPIRY_NEVER: None,
}
# How often the waiting tool looks at the database, and how often a running turn looks for new cards.
PERMISSION_POLL_SECONDS = 0.25
CARD_POLL_SECONDS = 0.5
# The summary the card shows is the exact command or the file and the change. It is never cut silently: past this
# many characters the text says how long it was, so the owner always knows something was left out.
MAX_SUMMARY_CHARS = 8000

# The one timestamp shape this module writes: UTC, ISO 8601, the shape `advisor_turns` uses.
STAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# The audit events of one card (ADR 0019 §3.3): the request, and the answer.
EVENT_REQUESTED = "ADVISOR_PERMISSION_REQUESTED"
EVENT_ANSWERED = "ADVISOR_PERMISSION_ANSWERED"
# The event that says a card became a card of an ended turn (ADR 0020 §3): the owner may still allow it, and doing so
# starts a continuation turn.
EVENT_TURN_ENDED = "ADVISOR_PERMISSION_TURN_ENDED"

# The denial the permission tool answers the CLI with after the short wait (ADR 0020 §3): the action did not run, the
# advisor goes on without it, and the card waits for the owner.
SHORT_WAIT_DENIAL = (
    "This action was sent to the owner for approval and has not run. Continue with the rest of the task without it, "
    "and list it in your final answer. The owner can still allow it later, and the program then starts a new turn "
    "for it."
)
# The denial of a card that closed expired (ADR 0020 §4).
EXPIRED_DENIAL = "The owner did not answer this request before it expired, so it is denied."
# The denial of a card the owner denied.
DENIED_DENIAL = "The owner denied this request."

# The tools whose card names the file and the change rather than the raw input.
_FILE_TOOLS: tuple[str, ...] = ("Edit", "MultiEdit", "Write", "NotebookEdit")


class PermissionRequestError(ValueError):
    """A card that cannot be answered as asked: the message says why, and ``code`` names the reason."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


class RequestConflict(PermissionRequestError):
    """The card was already answered, or the nonce is not the one it was made with (``409``)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="conflict")


class RequestExpired(PermissionRequestError):
    """The card waited past its ``[advisor] card_expiry`` and is a denial (``410``)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="expired")


def _connect(db_path: Path | str) -> Any:
    """A connection to the database, imported here so this module stays light for the settings screen."""
    from agi_maestro.db import connect

    return connect(Path(db_path))


def _record_event(conn: Any, event_type: str, *, details: Mapping[str, Any], jsonl_path: Path) -> None:
    """One audit event, written to the database and the JSONL log (ADR 0019 §3.3)."""
    from agi_maestro.db import record_event

    record_event(conn, event_type, details=dict(details), jsonl_path=jsonl_path)


# --- the modes -------------------------------------------------------------------------------------------------------

def normalize_mode(value: Any) -> str | None:
    """One mode name as the program spells it, or ``None`` when it is not a mode at all.

    ``auto_edits`` is the mode ADR 0020 §1 removed: a configuration that still names it is read as Auto, so every
    caller that normalizes a stored value gets the mode the program now runs.
    """
    text = str(value or "").strip().lower()
    if text in LEGACY_MODES:
        return LEGACY_MODES[text]
    return text if text in MODES else None


def is_legacy_mode(value: Any) -> bool:
    """Whether a stored mode name is one ADR 0020 §1 removed, so the Settings screen can say it was migrated."""
    return str(value or "").strip().lower() in LEGACY_MODES


def card_expiry_seconds(value: Any) -> int | None:
    """How long a card waits for the owner, in seconds, or ``None`` for ``never`` (ADR 0020 §4).

    An unknown value is ``never``: a card that waits for the owner is the safe answer, and the setting is validated
    where it is written.
    """
    return _CARD_EXPIRY_SECONDS.get(str(value or "").strip().lower(), None)


def normalize_card_expiry(value: Any) -> str | None:
    """One ``[advisor] card_expiry`` value as the program spells it, or ``None`` when it is not one."""
    text = str(value or "").strip().lower()
    return text if text in CARD_EXPIRY_CHOICES else None


def is_acting(mode: Any) -> bool:
    """Whether a mode lets the advisor act on the computer (every mode but Read)."""
    return normalize_mode(mode) in ACTING_MODES


def asks_with_a_card(mode: Any) -> bool:
    """Whether a mode attaches the CLI's permission tool, so the owner answers with a card."""
    return normalize_mode(mode) in CARD_MODES


# What a panel turn's advisor is told about its own mode (ADR 0020 §1): without it the model reads the general
# instructions, which describe the one-shot `ask`, and refuses to act in a mode that lets it.
_MODE_GUIDANCE: dict[str, str] = {
    MODE_READ: (
        "This panel turn runs in **Read** mode: you can only read files and use AGI Maestro's tools. You cannot run "
        "commands or change files. If the request needs that, say so: the owner can pick another permission mode for "
        "the advisor in Settings."
    ),
    MODE_MANUAL: (
        "This panel turn runs in **Manual** mode: you may run the commands and make the file changes the owner asks "
        "for, with your normal tools (the shell tool, Edit, Write). Every command and every file change is first shown "
        "to the owner as a permission card in the GUI, and it runs only if they allow it. So use the tool and let the "
        "CLI ask: do not refuse because you would need permission, and do not ask in your answer instead. The card "
        "waits two minutes: if the owner does not answer in that time the action is denied for now and the card stays "
        "waiting for them. A denial means the action did not happen: continue with the rest of the task without it and "
        "list it in your final answer."
    ),
    MODE_AUTO: (
        "This panel turn runs in **Auto** mode: everything inside the workspace folders runs at once, and only the "
        "locked actions ask — the program's own settings and data, anything outside the workspace folders, the "
        "computer's own settings and software, and git history that cannot be recovered. A locked action is first "
        "shown to the owner as a permission card in the GUI, and it runs only if they allow it. Use your normal tools "
        "and let the CLI ask: do not refuse because you would need permission. The card waits two minutes: if the "
        "owner does not answer in that time the action is denied for now and the card stays waiting for them. A denial "
        "means the action did not happen: continue with the rest of the task without it and list it in your final "
        "answer. The rule matches a command's text, not its effects, so a command can still reach a locked target "
        "indirectly."
    ),
    MODE_FULL: (
        "This panel turn runs in **Full** mode: every command and file change runs at once, with no card. Do only "
        "what the owner asked for, and before anything irreversible (deleting, overwriting, pushing, publishing, "
        "installing, changing a system setting) stop and ask in your answer instead of doing it."
    ),
}


def mode_instructions(mode: Any, folders: Iterable[Path | str] = ()) -> str:
    """The section a panel turn's instructions end with: the turn's mode and its workspace (ADR 0019 §3.1, §3.2).

    The general instructions describe the one-shot ``ask``, which can only read; a panel turn appends this section, so
    the advisor knows what this turn may do and asks through the CLI instead of refusing. Every claim about what ran
    still has to come from a tool result.
    """
    name = normalize_mode(mode) or MODE_READ
    lines = ["", "", "## This turn's permission mode", "", _MODE_GUIDANCE[name]]
    listed = [str(folder) for folder in folders]
    if is_acting(name):
        lines += ["", "The workspace folders you may work in:"]
        lines += [f"- `{folder}`" for folder in listed] or ["- (none)"]
        lines += [
            "",
            "Your own working directory is a scratch folder of the program, not a repository: use the absolute paths "
            "of the workspace folders. Never claim that something ran or changed unless a tool result shows it.",
        ]
    return "\n".join(lines) + "\n"


def cli_mode(mode: Any, values: Mapping[str, Sequence[str]], listed: Iterable[str]) -> str | None:
    """The CLI's own spelling of one mode, from the values the installed CLI lists.

    ``values`` is the backend's mapping of a program mode to the CLI's candidate values, in preference order: Claude
    spells Manual and Auto as the CLI's own default permission mode (``default``, or ``manual`` on a CLI that lists
    that name instead), because the program's permission tool decides what runs, not the CLI's mode. ``listed`` is
    what the CLI's own ``--permission-mode`` choices say, so a value the CLI does not know is never passed to it.
    """
    name = normalize_mode(mode)
    if name is None:
        return None
    known = {str(item).strip() for item in listed if str(item).strip()}
    for candidate in values.get(name, ()):
        if str(candidate) in known:
            return str(candidate)
    return None


def offered_modes(support: Any) -> tuple[str, ...]:
    """The modes one backend offers, as its installed CLI lists them (ADR 0019 §3.1, §3.6).

    Read is always offered: it is today's panel, and it needs nothing of the CLI. An acting mode is offered only when
    the CLI's own ``--permission-mode`` choices name a value for it, so a mode the installed CLI does not list is
    never offered and never run. A backend that declares no mapping (a fake, or a CLI that cannot be read) offers
    Read alone, which is the fail-closed answer the ADR asks for.
    """
    values = getattr(support, "permission_mode_values", None) or {}
    if not isinstance(values, Mapping) or not values:
        return (MODE_READ,)
    listed = listed_modes(support)
    offered = [MODE_READ]
    for mode in ACTING_MODES:
        if cli_mode(mode, values, listed) is not None:
            offered.append(mode)
    return tuple(offered)


def listed_modes(support: Any) -> tuple[str, ...]:
    """What the installed CLI lists for ``--permission-mode``, or nothing when it cannot be read."""
    reader = getattr(support, "permission_modes", None)
    if reader is None:
        return ()
    try:
        return tuple(str(item) for item in reader())
    except Exception:  # noqa: BLE001 - a CLI that cannot be asked offers Read alone
        return ()


def permission_tool_name(server_name: str) -> str:
    """The MCP name of the permission tool, as the CLI's ``--permission-prompt-tool`` takes it."""
    return f"mcp__{server_name}__{PERMISSION_TOOL_NAME}"


# --- the workspace ---------------------------------------------------------------------------------------------------

def _root_of(path: Path) -> bool:
    """Whether a path is a filesystem root: ``/`` on POSIX, ``C:\\`` on Windows."""
    return path.parent == path


def _resolved(path: Path) -> Path:
    """``path`` with its symlinks resolved, or the path itself when it cannot be resolved."""
    try:
        return Path(path).resolve()
    except OSError:
        return Path(path)


def _covers(folder: Path, target: Path) -> str | None:
    """How ``folder`` relates to ``target``: the same folder, inside it, or a folder that contains it.

    ``None`` when the two are unrelated. The three answers are the three ways a listed folder would hand the advisor
    a directory the program keeps to itself: the directory itself, a folder inside it, or a parent of it (which
    exposes everything below, the directory included).
    """
    if folder == target:
        return "is"
    if folder.is_relative_to(target):
        return "inside"
    if target.is_relative_to(folder):
        return "contains"
    return None


def workspace_reason(
    folder: Any, *, home: Path | None = None, config_dir: Path | None = None
) -> str | None:
    """Why one folder cannot be in ``[advisor] workspace``, or ``None`` when it can (ADR 0019 §3.2).

    A folder must be an absolute path that exists, and it must not be the data directory, a folder inside it, a
    folder that contains it, the configuration directory (or a folder inside it, or one that contains it), a
    filesystem root or the home folder itself: the advisor's working directory is the program's own, and the data
    directory holds the database, the password's hash and the Engine's token while the configuration directory holds
    ``config.toml`` and ``secrets.toml``. Symlinks are resolved first, so a link to the data directory is the data
    directory.

    ``home`` is the data directory the caller means (the Engine's own, when the API asks); without it the platform's
    default is read. ``config_dir`` is the folder ``config.toml`` lives in, read from the platform when it is not
    given.
    """
    text = str(folder or "").strip()
    if not text:
        return "is empty"
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        return "is not an absolute path"
    try:
        resolved = candidate.resolve()
    except (OSError, ValueError):
        # ValueError: an embedded NUL byte, which no filesystem path can hold.
        return "cannot be resolved"
    if _root_of(resolved):
        return "is a filesystem root"
    if not resolved.is_dir():
        return "is not a folder that exists"
    user_home = _resolved(paths.user_home())
    if resolved == user_home:
        return "is the home folder itself"
    data = _resolved(Path(home) if home is not None else paths.app_home())
    data_relation = _covers(resolved, data)
    if data_relation == "is" or data_relation == "inside":
        return "is the data directory or a folder inside it"
    try:
        config = _resolved(Path(config_dir) if config_dir is not None else paths.config_path().parent)
    except (OSError, ValueError):
        config = None
    config_relation = _covers(resolved, config) if config is not None else None
    if config_relation == "is" or config_relation == "inside":
        return "is the configuration directory or a folder inside it"
    if data_relation == "contains":
        return "is a folder that contains the data directory"
    if config_relation == "contains":
        return "is a folder that contains the configuration directory"
    if user_home.is_relative_to(resolved):
        return "is a folder that contains the home folder"
    return None


def workspace_problems(
    folders: Iterable[Any], *, home: Path | None = None, config_dir: Path | None = None
) -> list[str]:
    """Every reason the listed folders cannot be the advisor's workspace, in the order they are listed.

    An empty list is a valid workspace for Read and a refusal for every acting mode: the owner names the folders
    first (ADR 0019 §3.2).
    """
    problems: list[str] = []
    for folder in folders or ():
        reason = workspace_reason(folder, home=home, config_dir=config_dir)
        if reason is not None:
            problems.append(f"{str(folder or '').strip() or '(empty)'} {reason}")
    return problems


def workspace_folders(folders: Iterable[Any]) -> tuple[Path, ...]:
    """The listed folders as resolved paths, in the order the owner listed them."""
    resolved: list[Path] = []
    for folder in folders or ():
        try:
            resolved.append(Path(str(folder)).expanduser().resolve())
        except OSError:
            continue
    return tuple(resolved)


# --- the locked actions (ADR 0020 §2) --------------------------------------------------------------------------------

# The tools whose input names a file the advisor changes.
_WRITE_TOOLS: tuple[str, ...] = ("Edit", "MultiEdit", "Write", "NotebookEdit")
# The tools whose input is a command line.
_COMMAND_TOOLS: tuple[str, ...] = ("Bash", "PowerShell", "Shell", "Terminal", "RunCommand")
# The program's own commands that change its settings, its schedule, its projects, its advisor, its own upkeep or its
# own code (ADR 0020 §2.1, ADR 0025 §5). `update` brings new software to the computer and `update mode auto` lets it
# arrive unasked; `upkeep` repairs and tunes the program's own state. The rule matches a command's text, not its
# effects, so `update --check` and `upkeep show` are locked too: the advisor asks, and the owner decides.
_LOCKED_AGIMAESTRO_COMMANDS: frozenset[str] = frozenset(
    {
        "config", "schedule", "project-settings", "apply-policy", "advisor", "engine", "gui", "mcp", "notify",
        "register", "init", "setup", "update", "upkeep",
    }
)
# The environment names a command may not touch (ADR 0020 §2.1).
_LOCKED_ENVIRONMENT_NAMES: tuple[str, ...] = ("AGI_MAESTRO_ROLE", "AGI_MAESTRO_HOME")
# The programs that change the computer's own settings and software (ADR 0020 §2.3), with the reason the card shows.
_SYSTEM_PROGRAMS: dict[str, str] = {
    "schtasks": "changes the computer's scheduled tasks",
    "systemctl": "changes the computer's services",
    "launchctl": "changes the computer's services",
    "crontab": "changes the computer's scheduled tasks",
    "reg": "changes the registry",
    "regedit": "changes the registry",
    "setx": "changes the environment variables",
    "winget": "installs software for the whole computer",
    "choco": "installs software for the whole computer",
    "scoop": "installs software for the whole computer",
    "msiexec": "installs software for the whole computer",
    "apt": "installs software for the whole computer",
    "apt-get": "installs software for the whole computer",
    "dnf": "installs software for the whole computer",
    "yum": "installs software for the whole computer",
    "brew": "installs software for the whole computer",
    "snap": "installs software for the whole computer",
    "pacman": "installs software for the whole computer",
    "zypper": "installs software for the whole computer",
    "apk": "installs software for the whole computer",
    "ufw": "changes the firewall",
    "iptables": "changes the firewall",
    "ip6tables": "changes the firewall",
    "firewall-cmd": "changes the firewall",
    "pfctl": "changes the firewall",
    "useradd": "changes the computer's user accounts",
    "userdel": "changes the computer's user accounts",
    "usermod": "changes the computer's user accounts",
    "adduser": "changes the computer's user accounts",
    "deluser": "changes the computer's user accounts",
    "passwd": "changes the computer's user accounts",
    "chpasswd": "changes the computer's user accounts",
    "dscl": "changes the computer's user accounts",
}
# The PowerShell commands that change the computer's own settings (ADR 0020 §2.3).
_SYSTEM_POWERSHELL: dict[str, str] = {
    "set-itemproperty": "changes the registry",
    "new-itemproperty": "changes the registry",
    "remove-itemproperty": "changes the registry",
    "new-netfirewallrule": "changes the firewall",
    "set-netfirewallprofile": "changes the firewall",
    "remove-netfirewallrule": "changes the firewall",
    "new-localuser": "changes the computer's user accounts",
    "set-localuser": "changes the computer's user accounts",
    "remove-localuser": "changes the computer's user accounts",
    "add-localgroupmember": "changes the computer's user accounts",
    "remove-localgroupmember": "changes the computer's user accounts",
}
# The registry paths a PowerShell command may not write (ADR 0020 §2.3).
_REGISTRY_MARKERS: tuple[str, ...] = ("hklm:", "hkcu:", "hkcr:", "hku:", "hkcc:", "registry::")
# The verbs of `sc` that change a service; `sc query` and its read-only siblings are not locked.
_SC_READ_VERBS: frozenset[str] = frozenset(
    {"query", "queryex", "qc", "qdescription", "qfailure", "qtriggerinfo", "enumdepend", "getdisplayname",
     "getkeyname", "sdshow", "showsid"}
)
# The directory names that mark a virtual environment, so `pip` inside one is not a global install (ADR 0020 §2.3).
_VENV_MARKERS: frozenset[str] = frozenset({".venv", "venv", ".virtualenv", "virtualenv", "envs", "conda"})
# The subcommands that install or remove software: `pip --version` and `npm ls -g` change nothing, so they are not
# locked even though the program is one that can.
_INSTALL_SUBCOMMANDS: frozenset[str] = frozenset(
    {"install", "uninstall", "i", "add", "update", "up", "upgrade", "remove", "rm", "un", "link", "ci"}
)
# The git subcommands whose flags rewrite history that cannot be recovered (ADR 0020 §2.4).
_GIT_FORCE_FLAGS: frozenset[str] = frozenset(
    {"--force", "-f", "--force-with-lease", "--force-if-includes", "--delete", "-d", "--mirror"}
)
# The git global options that take a value, so the subcommand is read after them.
_GIT_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
)
# The redirection operators a command line may put in front of a path: `>`, `>>`, `<`, `2>`, `&>` (ADR 0020 §2.2).
_REDIRECTION_PREFIXES: tuple[str, ...] = (">>", ">", "<", "&>", ">&")
# The home and application-data environment references a word may carry. The rule cannot resolve them here, so a
# word that carries one is locked rather than guessed at (ADR 0020 §2.2).
_ENV_PATH_MARKERS: tuple[str, ...] = (
    "$home",
    "${home}",
    "$userprofile",
    "${userprofile}",
    "$env:",
    "%appdata%",
    "%userprofile%",
    "%homepath%",
    "%localappdata%",
    "%home%",
)
# The wrappers that run the command after them unchanged, so the program is read after the wrapper (ADR 0020 §2).
_TRANSPARENT_WRAPPERS: frozenset[str] = frozenset({"env", "sudo", "command", "exec", "nohup", "timeout"})
# The flags of those wrappers that take a value, so the value is never read as the program.
_WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "sudo": frozenset(
        {
            "-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from", "-h", "--host", "-r", "--role",
            "-t", "--type", "-U", "--other-user", "-D", "--chdir", "-R", "--chroot",
        }
    ),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "nohup": frozenset(),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
}
# The wrappers whose first non-flag word is a value of their own: `timeout 5 <command>`.
_WRAPPER_VALUE_WORDS: frozenset[str] = frozenset({"timeout"})
# The extensions a Windows program name may carry, so `npm.cmd` is `npm` and `agimaestro.bat` is `agimaestro`.
_PROGRAM_EXTENSIONS: tuple[str, ...] = (".exe", ".cmd", ".bat", ".ps1", ".com", ".pif", ".scr")
# The PowerShell parameter whose value is the command as base64 instead of the command itself (ADR 0020 §2).
_PS_ENCODED_FLAG = "encodedcommand"
# The keys a command tool names its working directory with (ADR 0020 §2.2).
_CWD_KEYS: tuple[str, ...] = ("cwd", "workdir", "working_directory")


def _basename(token: str) -> str:
    """The program name of one token, lowercased and without its directory or its Windows extension.

    ``npm.cmd``, ``scoop.bat``, ``agimaestro.ps1`` and ``tool.com`` are the programs they name, so a Windows
    extension never hides a program the rule knows (ADR 0020 §2.3).
    """
    text = str(token or "").strip().strip("\"'")
    for separator in ("/", "\\"):
        if separator in text:
            text = text.rsplit(separator, 1)[1]
    lowered = text.lower()
    for extension in _PROGRAM_EXTENSIONS:
        if lowered.endswith(extension) and len(lowered) > len(extension):
            return lowered[: -len(extension)]
    return lowered


def _split_segments(command: str) -> list[str]:
    """One command line split into the commands it runs, quotes respected.

    The separators are ``&&``, ``||``, ``;``, ``|``, ``&`` and newlines, and the ones that open a command of their
    own: a subshell's ``(`` and ``)``, a command substitution's ``$(`` and a backtick. A chain is several commands,
    and each one is decided on its own: ``git status && git push --force`` is a force push, ``cd /tmp && ls`` names a
    path outside the workspace, and ``echo $(git push --force)`` runs one too.
    """
    segments: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in str(command or ""):
        if char == "`":
            # A backtick is a command substitution even inside double quotes, so it always opens a command.
            segments.append("".join(current))
            current = []
            continue
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
            continue
        if char in "&|;\n()":
            segments.append("".join(current))
            current = []
            continue
        current.append(char)
    segments.append("".join(current))
    return [segment.strip() for segment in segments if segment.strip()]


def _tokens(segment: str) -> list[str]:
    """One segment as words, quotes removed and backslashes kept (a Windows path is not an escape)."""
    tokens: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in str(segment or ""):
        if quote is not None:
            if char == quote:
                quote = None
            else:
                current.append(char)
            continue
        if char in "\"'":
            quote = char
            continue
        if char.isspace():
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(char)
    if current:
        tokens.append("".join(current))
    return tokens


def _looks_like_path(token: str) -> bool:
    """Whether one word names a path the rule can decide: an absolute one, ``~``, ``.``/``..`` or ``./``/``../``.

    A bare file name (``out.txt``), a relative path with a separator (``src/agi_maestro``), a git ref
    (``origin/main``) and a URL (``https://example.com``) are not read as paths: the rule is a match on the command's
    text, and only a word that says where it lands can be decided. The advisor is told to use the absolute paths of
    the workspace folders, so an absolute word is the one that matters.

    A word that walks up with ``..`` in the middle (``a/../../../../config.toml``) is a path too: it says where it
    lands, and the rule resolves it before deciding (ADR 0020 §2.2).
    """
    text = str(token or "").strip()
    if not text or text.startswith("-"):
        return False
    if text in (".", ".."):
        return True
    if text.startswith("~"):
        return True
    # A one-letter switch (`cmd /c`, `dir /s`, `xcopy /e`) is an option, not the root's one-letter folder.
    if len(text) == 2 and text[0] == "/" and (text[1].isalpha() or text[1] == "?"):
        return False
    if text.startswith(("/", "\\")):
        return True
    if len(text) > 1 and text[1] == ":" and text[0].isalpha():
        return True
    if text.startswith(("./", "../", ".\\", "..\\")):
        return True
    return "/../" in text or "\\..\\" in text or text.endswith(("/..", "\\.."))


def _strip_redirection(token: str) -> str:
    """One word without the redirection operator in front of it: ``>C:\\x`` is ``C:\\x`` (ADR 0020 §2.2).

    ``echo x >C:\\out.txt``, ``cat >>~/.agi-maestro/x`` and ``cmd 2>C:\\x`` all name the path after the operator, so
    the operator is not part of the word the rule decides.
    """
    text = str(token or "")
    index = 0
    while index < len(text) and text[index].isdigit():
        index += 1
    rest = text[index:]
    for prefix in _REDIRECTION_PREFIXES:
        if rest.startswith(prefix):
            return rest[len(prefix):]
    return text


def _env_path_marker(token: str) -> str | None:
    """The home or application-data environment reference one word carries, or ``None`` (ADR 0020 §2.2).

    ``$HOME/x``, ``${HOME}/x``, ``%APPDATA%\\x``, ``%USERPROFILE%\\x`` and PowerShell's ``$env:`` name a folder the
    rule cannot resolve here, so a word that carries one is locked rather than guessed at.
    """
    text = str(token or "").lower()
    for marker in _ENV_PATH_MARKERS:
        if marker in text:
            return marker
    return None


def _path_words(tokens: Sequence[str]) -> list[str]:
    """Every word of one segment that names a path, ``--flag=value`` and ``NAME=value`` included.

    A redirection operator in front of the word is not part of it: ``echo x >C:\\out.txt`` names ``C:\\out.txt``.
    """
    words: list[str] = []
    for token in tokens:
        text = _strip_redirection(str(token))
        if "=" in text and not text.startswith("="):
            name, _sep, value = text.partition("=")
            if name.startswith("-") or (name and name.replace("_", "").isalnum()):
                if _looks_like_path(value):
                    words.append(value)
                continue
        if _looks_like_path(text):
            words.append(text)
    return words


def _inside(path: Path, folder: Path) -> bool:
    """Whether ``path`` is ``folder`` or inside it, both already resolved."""
    try:
        return path == folder or path.is_relative_to(folder)
    except (OSError, ValueError):
        return False


def _resolve_word(word: str, *, home: Path) -> Path | None:
    """One path word as an absolute path, or ``None`` when it cannot be read.

    A relative word is resolved against the data directory, because that is where the advisor's own working directory
    lives (``<home>/advisor/turns/<turn_id>``): a relative path is therefore never inside a workspace folder, which
    the workspace rules keep outside the data directory.
    """
    text = str(word or "").strip()
    if not text:
        return None
    # A Windows path (`C:\\x`, `sub\\..\\x`) on a POSIX machine is no path this machine can resolve: it is not read
    # as a relative word that lands in the scratch folder, it is unreadable, and so it is locked.
    if not osplatform.IS_WINDOWS and ("\\" in text or (len(text) > 1 and text[1] == ":" and text[0].isalpha())):
        return None
    try:
        candidate = Path(text).expanduser()
        if not candidate.is_absolute():
            # The advisor's working directory is `<home>/advisor/turns/<turn_id>`: a relative word lands there.
            candidate = home / "advisor" / "turns" / "_turn" / candidate
        return candidate.resolve()
    except (OSError, ValueError):
        return None


def _path_reason(
    word: str, *, workspace: Sequence[Path], home: Path, config_dir: Path | None, verb: str
) -> str | None:
    """Why one path word is locked, or ``None`` when it is inside a workspace folder (ADR 0020 §2.1-§2.2).

    The program's own data and configuration are checked first: they are locked even when a listed folder would
    contain them, because the workspace rules keep them apart anyway and the program's own files are never the
    advisor's to write. A word that cannot be read as a path is locked: the rule never guesses that it is inside the
    workspace.
    """
    target = _resolve_word(word, home=home)
    if target is None:
        return "names a path that cannot be read on this machine"
    # The advisor's own scratch folders (its working directory, `<home>/advisor/turns/<turn_id>`) are its to write:
    # a relative path lands there, and nothing the program reads lives there.
    if _inside(target, _resolved(home / "advisor" / "turns")) and target != _resolved(home / "advisor" / "turns"):
        return None
    if _inside(target, home):
        return f"{verb} inside the program's data directory"
    if config_dir is not None and _inside(target, config_dir):
        return f"{verb} the program's own configuration"
    if any(_inside(target, folder) for folder in workspace):
        return None
    return f"{verb} outside the workspace folders"


def _is_posix_command_flag(token: str) -> bool:
    """Whether one POSIX shell flag asks for the command string: ``-c``, ``-lc``, ``-ec`` (ADR 0020 §2)."""
    text = str(token or "")
    if not text.startswith("-") or text.startswith("--"):
        return False
    letters = text[1:]
    return bool(letters) and letters.isalpha() and "c" in letters


def _is_encoded_command_flag(token: str) -> bool:
    """Whether one PowerShell flag is an abbreviation of ``-EncodedCommand`` (ADR 0020 §2)."""
    text = str(token or "").lower()
    if not text.startswith("-") or text.startswith("--"):
        return False
    letters = text[1:]
    return bool(letters) and _PS_ENCODED_FLAG.startswith(letters)


def _decode_powershell(payload: str) -> str | None:
    """The text a PowerShell ``-EncodedCommand`` payload carries, or ``None`` when it cannot be read (ADR 0020 §2).

    PowerShell encodes the command as base64 of UTF-16LE text. A payload that is not base64, or that decodes to
    nothing, is ``None``: the caller locks it rather than letting an unreadable command through.
    """
    text = str(payload or "").strip().strip("\"'")
    if not text:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    for encoding in ("utf-16-le", "utf-8"):
        try:
            decoded = raw.decode(encoding)
        except (UnicodeDecodeError, ValueError):
            continue
        if decoded.strip():
            return decoded
    return None


def _powershell_encoded_command(tokens: Sequence[str]) -> tuple[str, bool] | None:
    """The command a PowerShell ``-EncodedCommand`` carries, and whether it could be decoded (ADR 0020 §2).

    ``None`` when the segment is not a PowerShell one or carries no encoded command. A payload that cannot be
    decoded answers ``("", False)``, which the caller locks: an unreadable command is never let through.
    """
    if not tokens or _basename(tokens[0]) not in ("powershell", "pwsh"):
        return None
    rest = list(tokens[1:])
    for index, token in enumerate(rest):
        if not _is_encoded_command_flag(token):
            continue
        payload = rest[index + 1] if index + 1 < len(rest) else ""
        decoded = _decode_powershell(payload)
        return (decoded, True) if decoded is not None else ("", False)
    return None


def _wrapper_inner(tokens: Sequence[str]) -> str | None:
    """The command a shell wrapper runs, or ``None`` when the segment is not a wrapper (ADR 0020 §2).

    ``bash -c "<command>"``, ``bash -lc "<command>"``, ``sh -ec``, ``powershell -Command "<command>"``,
    ``pwsh -c`` and ``cmd /c`` all hide the real command behind a flag, so the inner text is decided exactly as a
    command of its own. A PowerShell ``-EncodedCommand`` is decided by :func:`_powershell_encoded_command` first.
    """
    if not tokens:
        return None
    program = _basename(tokens[0])
    rest = list(tokens[1:])
    if program in ("bash", "sh", "zsh", "dash", "ksh", "fish"):
        for index, token in enumerate(rest):
            if token == "--command" or _is_posix_command_flag(token):
                return " ".join(rest[index + 1:]) or None
        return None
    if program in ("powershell", "pwsh"):
        for index, token in enumerate(rest):
            if token.lower() in ("-command", "-c", "/command"):
                return " ".join(rest[index + 1:]) or None
        return None
    if program in ("cmd", "cmd.exe"):
        for index, token in enumerate(rest):
            if token.lower() in ("/c", "/k"):
                return " ".join(rest[index + 1:]) or None
        return None
    return None


def _short_flag_letters(argument: str) -> str:
    """The letters of one combined short flag (``-uf`` is ``uf``), or ``""`` when it is not one (ADR 0020 §2.4)."""
    text = str(argument or "")
    if len(text) < 2 or not text.startswith("-") or text.startswith("--"):
        return ""
    return text[1:]


def _git_reason(tokens: Sequence[str], *, pushes: bool) -> str | None:
    """Why one ``git`` segment rewrites history that cannot be recovered, or ``None`` (ADR 0020 §2.4).

    A force is read however git spells it: ``--force``, ``-f``, ``--force-with-lease`` and its
    ``--force-with-lease=<ref>:<sha>`` form, a combined short flag that carries ``f`` (``-uf``), and a refspec that
    starts with ``+``. A deletion is read the same way: ``--delete``, ``-d``, a ``:<ref>`` refspec, and ``branch``'s
    ``-D`` or its ``-d`` with ``-f``, split or combined.
    """
    rest = list(tokens[1:])
    index = 0
    while index < len(rest):
        token = rest[index]
        if token in _GIT_VALUE_FLAGS:
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        break
    if index >= len(rest):
        return None
    subcommand = rest[index].lower()
    arguments = rest[index + 1:]
    lowered = [argument.lower() for argument in arguments]
    if subcommand == "push":
        for argument in arguments:
            text = str(argument)
            if text.lower() in _GIT_FORCE_FLAGS:
                return "rewrites git history that cannot be recovered"
            if text.lower().startswith("--force-with-lease"):
                return "rewrites git history that cannot be recovered"
            if text.startswith("+") and len(text) > 1:
                return "rewrites git history that cannot be recovered"
            if text.startswith(":") and len(text) > 1:
                return "deletes a branch on the remote"
            if "f" in _short_flag_letters(text):
                return "rewrites git history that cannot be recovered"
        return None
    if subcommand == "branch":
        letters = "".join(_short_flag_letters(argument) for argument in arguments)
        if "D" in letters:
            return "deletes a branch that cannot be recovered"
        if "d" in letters and "f" in letters:
            return "deletes a branch that cannot be recovered"
        if "--delete" in lowered and "--force" in lowered:
            return "deletes a branch that cannot be recovered"
        return None
    if subcommand == "reset":
        if "--hard" in lowered:
            return "discards commits and working-tree changes that cannot be recovered"
        return None
    if subcommand in ("filter-branch", "filter-repo"):
        return "rewrites git history that cannot be recovered"
    if subcommand == "reflog":
        if arguments and arguments[0].lower() == "expire":
            return "expires the reflog, so lost commits cannot be recovered"
        return None
    if subcommand == "gc":
        for position, argument in enumerate(lowered):
            if argument == "--prune=now" or argument == "--prune-now":
                return "prunes unreachable objects that cannot be recovered"
            if argument == "--prune" and position + 1 < len(lowered) and lowered[position + 1] == "now":
                return "prunes unreachable objects that cannot be recovered"
        return None
    if subcommand == "tag":
        if "-d" in arguments or "--delete" in lowered:
            if pushes:
                return "deletes a tag that was pushed"
        return None
    return None


def _sets_virtual_env(tokens: Sequence[str]) -> bool:
    """Whether one segment assigns ``VIRTUAL_ENV``, so its pip runs inside that environment (ADR 0020 §2.3)."""
    for token in tokens:
        name, sep, value = str(token).partition("=")
        if sep and name.strip().upper() == "VIRTUAL_ENV" and value.strip():
            return True
    return False


def _pip_is_global(
    tokens: Sequence[str], arguments: Sequence[str] | None = None, *, virtual_env: bool = False
) -> bool:
    """Whether a ``pip`` invocation installs outside a virtual environment (ADR 0020 §2.3).

    Only the executable decides whether pip runs inside a virtual environment: a pip or ``python`` whose own path
    sits in one (``.venv``, ``venv``, ``virtualenv``, a conda ``envs`` folder) is inside it, and so is a command that
    assigns ``VIRTUAL_ENV``. A package name or a path in the arguments never makes the install local, so
    ``pip install virtual_env`` and ``pip install /workspace/venv/pkg`` are the computer's own Python. A pip that
    installs nothing (``pip --version``, ``pip list``) changes nothing, so it is not locked either. ``arguments`` is
    what follows the program, which for ``python -m pip`` is what follows the module.
    """
    if virtual_env:
        return False
    program = str(tokens[0]) if tokens else ""
    parts = [part for part in program.lower().replace("\\", "/").split("/") if part]
    if any(part in _VENV_MARKERS for part in parts[:-1]):
        return False
    return _installs_software(list(tokens)[1:] if arguments is None else arguments)


def _installs_software(arguments: Sequence[str]) -> bool:
    """Whether one package-manager command installs or removes something, rather than only reading (ADR 0020 §2.3).

    Every argument is read, not only the first: ``pip --proxy http://x install evil`` and
    ``npm --prefix /workspace -g install evil`` install, and ``pip --version`` does not.
    """
    for token in arguments:
        text = str(token).strip().lower()
        if text.startswith("-"):
            continue
        if text in _INSTALL_SUBCOMMANDS:
            return True
    return False


def _is_assignment(token: str) -> bool:
    """Whether one word is a leading ``NAME=value`` environment assignment (ADR 0020 §2)."""
    text = str(token or "")
    name, sep, _value = text.partition("=")
    if not sep or not name or name.startswith("-"):
        return False
    return name.replace("_", "").isalnum() and not name[0].isdigit()


def _strip_prefixes(tokens: Sequence[str]) -> list[str]:
    """One segment without the prefixes that do not change the command it runs (ADR 0020 §2).

    ``FOO=1 git push --force``, ``env git push --force``, ``sudo git push --force``, ``command git push --force``,
    ``exec git push --force``, ``nohup git push --force`` and ``timeout 5 git push --force`` all run the command
    after the prefix, so the program is read after it. A prefix that names no command leaves the segment as it is.
    """
    rest = list(tokens)
    while rest:
        if _is_assignment(rest[0]):
            rest = rest[1:]
            continue
        program = _basename(rest[0])
        if program not in _TRANSPARENT_WRAPPERS:
            break
        rest = rest[1:]
        values = _WRAPPER_VALUE_FLAGS.get(program, frozenset())
        while rest and rest[0].startswith("-"):
            flag = rest[0]
            rest = rest[1:]
            if flag in values:
                rest = rest[1:]
        if program in _WRAPPER_VALUE_WORDS and rest:
            rest = rest[1:]
    return rest


def _is_agimaestro_program(program: str) -> bool:
    """Whether one program name is the program's own command (ADR 0020 §2.1)."""
    return program in ("agimaestro", "agi-maestro", "agi_maestro")


def _is_python_program(program: str) -> bool:
    """Whether one program name is a Python interpreter, ``python3`` and ``python3.12`` included (ADR 0020 §2.1)."""
    text = str(program or "")
    if text == "py":
        return True
    if not text.startswith("python"):
        return False
    tail = text[len("python"):]
    if not tail:
        return True
    if tail.startswith(".") or tail.endswith("."):
        return False
    return all(part.isdigit() for part in tail.split(".") if part)


def _python_module(arguments: Sequence[str]) -> tuple[str | None, list[str]]:
    """The module one ``python`` invocation runs with ``-m``, and what follows it (ADR 0020 §2.1).

    ``-m agi_maestro``, ``-magi_maestro`` and ``-m agi_maestro.cli`` all name the program's own module.
    """
    rest = list(arguments)
    for index, token in enumerate(rest):
        text = str(token)
        if text == "-m":
            module = rest[index + 1] if index + 1 < len(rest) else ""
            return module.lower(), rest[index + 2:]
        if text.startswith("-m") and len(text) > 2:
            return text[2:].lower(), rest[index + 1:]
    return None, []


def _is_agimaestro_module(module: str) -> bool:
    """Whether one module name is the program's own package, ``agi_maestro.cli`` included (ADR 0020 §2.1)."""
    text = str(module or "").lower()
    return text in ("agi_maestro", "agi-maestro") or text.startswith(("agi_maestro.", "agi-maestro."))


def _segment_reason(
    tokens: Sequence[str], *, workspace: Sequence[Path], home: Path, config_dir: Path | None, pushes: bool
) -> str | None:
    """Why one command segment is locked, or ``None`` when it is not (ADR 0020 §2)."""
    if not tokens:
        return None
    original = list(tokens)
    tokens = _strip_prefixes(original)
    if not tokens:
        return None
    encoded = _powershell_encoded_command(tokens)
    if encoded is not None:
        decoded, readable = encoded
        if not readable:
            return "runs a PowerShell command the rule cannot read"
        return _command_reason(decoded, workspace=workspace, home=home, config_dir=config_dir)
    inner = _wrapper_inner(tokens)
    if inner is not None:
        return _command_reason(inner, workspace=workspace, home=home, config_dir=config_dir)
    text = " ".join(tokens)
    lowered = text.lower()
    for name in _LOCKED_ENVIRONMENT_NAMES:
        if name.lower() in lowered:
            return f"touches {name}, which the program's own guards read"
    program = _basename(tokens[0])
    arguments = list(tokens[1:])
    lowered_arguments = [argument.lower() for argument in arguments]
    if _is_agimaestro_program(program):
        subcommand = next((argument.lower() for argument in arguments if not argument.startswith("-")), "")
        if subcommand in _LOCKED_AGIMAESTRO_COMMANDS:
            return f"runs the program's own `agimaestro {subcommand}` command"
        return None
    if _is_python_program(program):
        module, rest = _python_module(arguments)
        if module is not None:
            if _is_agimaestro_module(module):
                subcommand = next((argument.lower() for argument in rest if not argument.startswith("-")), "")
                if subcommand in _LOCKED_AGIMAESTRO_COMMANDS:
                    return f"runs the program's own `agimaestro {subcommand}` command"
                return None
            if module == "pip":
                if _pip_is_global(tokens, rest, virtual_env=_sets_virtual_env(original)):
                    return "installs software for the whole computer"
                return None
    if program == "git":
        return _git_reason(tokens, pushes=pushes)
    if program == "sc":
        verb = next((argument.lower() for argument in arguments if not argument.startswith("-")), "")
        if verb and verb not in _SC_READ_VERBS:
            return "changes the computer's services"
        return None
    if program == "net":
        verb = next((argument.lower() for argument in arguments if not argument.startswith("-")), "")
        if verb in ("user", "localgroup", "group"):
            return "changes the computer's user accounts"
        return None
    if program == "netsh":
        if "advfirewall" in lowered_arguments or "firewall" in lowered_arguments:
            return "changes the firewall"
        return None
    if program == "npm":
        if any(argument in ("-g", "--global", "--location=global") for argument in lowered_arguments):
            if _installs_software(arguments):
                return "installs software for the whole computer"
        return None
    if program in ("pip", "pip3", "pipx"):
        if _pip_is_global(tokens, virtual_env=_sets_virtual_env(original)):
            return "installs software for the whole computer"
        return None
    if program in _SYSTEM_PROGRAMS:
        return _SYSTEM_PROGRAMS[program]
    if program in _SYSTEM_POWERSHELL:
        if program == "set-itemproperty" or program == "new-itemproperty" or program == "remove-itemproperty":
            if any(marker in lowered for marker in _REGISTRY_MARKERS):
                return _SYSTEM_POWERSHELL[program]
            return None
        return _SYSTEM_POWERSHELL[program]
    return None


def _command_reason(
    command: str, *, workspace: Sequence[Path], home: Path, config_dir: Path | None
) -> str | None:
    """Why one command line is locked, or ``None`` when it is not (ADR 0020 §2).

    The line is split into its chained commands, and each one is decided on its own: a wrapper's inner command, the
    program it runs, and every path it names. A path inside a workspace folder is fine; a path inside the data
    directory, the configuration directory or anywhere else is locked, and so is a word that names one through a
    home or application-data environment reference the rule cannot resolve.
    """
    segments = [_tokens(segment) for segment in _split_segments(command)]
    stripped = [_strip_prefixes(tokens) for tokens in segments]
    pushes = any(
        tokens and _basename(tokens[0]) == "git" and "push" in [token.lower() for token in tokens[1:]]
        for tokens in stripped
    )
    for tokens in segments:
        reason = _segment_reason(
            tokens, workspace=workspace, home=home, config_dir=config_dir, pushes=pushes
        )
        if reason is not None:
            return reason
        for token in tokens:
            marker = _env_path_marker(token)
            if marker is not None:
                return f"names a path through {marker}, which the rule cannot resolve"
        for word in _path_words(tokens):
            reason = _path_reason(
                word, workspace=workspace, home=home, config_dir=config_dir, verb="names a path"
            )
            if reason is not None:
                return reason
    return None


def locked_reason(
    tool_name: Any,
    tool_input: Any,
    *,
    workspace: Iterable[Any] = (),
    home: Path | str | None = None,
    config_path: Path | str | None = None,
) -> str | None:
    """Why Auto still asks the owner for this action, or ``None`` when it runs at once (ADR 0020 §2).

    The four classes of the ADR, in the order it lists them:

    1. the program's own settings and data — a write inside the data directory or the configuration directory, the
       password's hash file and the Engine's token (both live in the data directory), a command that runs the
       program's own setting, scheduling, project or advisor commands, and a command that touches
       ``AGI_MAESTRO_ROLE`` or ``AGI_MAESTRO_HOME``;
    2. anything outside the workspace folders — a file written outside them, and a command whose working directory or
       named paths are outside them;
    3. the computer's own settings and software — scheduled tasks and services, the registry and the environment,
       system package managers and global installs, the firewall and user accounts;
    4. git history that cannot be recovered — a forced or deleting push, ``branch -D``, ``reset --hard``,
       ``filter-branch``/``filter-repo``, ``reflog expire``, ``gc --prune=now`` and a deleted tag that is pushed.

    A file change is decided on its exact path, so the rule is exact. A command is decided on its text, so a command
    can reach a locked target indirectly, through a script it runs: Auto is a convenience, not a lock (ADR 0020 §2).

    A request the rule cannot decide is locked, never allowed: a write that names no path, a path that cannot be
    read, and a command whose working directory is outside the workspace folders all raise a card.

    ``workspace`` is the folders the owner listed, ``home`` the data directory and ``config_path`` the
    ``config.toml`` the program reads; without them the platform's own paths are read.
    """
    folders = workspace_folders(workspace)
    data = _resolved(Path(home) if home is not None else paths.app_home())
    try:
        config_dir = _resolved(Path(config_path).parent if config_path is not None else paths.config_path().parent)
    except (OSError, ValueError):
        config_dir = None
    name = str(tool_name or "").strip()
    data_input = tool_input if isinstance(tool_input, Mapping) else {}
    if name in _WRITE_TOOLS:
        target = _text_of(
            data_input.get("file_path") or data_input.get("notebook_path") or data_input.get("path")
        ).strip()
        if not target:
            # A write whose path the request does not name cannot be shown to be inside the workspace, so it is
            # locked: the rule never guesses (ADR 0020 §2.2).
            return "writes a file whose path the request does not name"
        return _path_reason(target, workspace=folders, home=data, config_dir=config_dir, verb="writes")
    if name in _COMMAND_TOOLS or (name and isinstance(data_input.get("command"), str)):
        command = _text_of(data_input.get("command")).strip()
        if not command:
            return None
        reason = _command_reason(command, workspace=folders, home=data, config_dir=config_dir)
        if reason is not None:
            return reason
        # The working directory the request names is a path like any other (ADR 0020 §2.2).
        for key in _CWD_KEYS:
            value = _text_of(data_input.get(key)).strip()
            if not value:
                continue
            reason = _path_reason(
                value, workspace=folders, home=data, config_dir=config_dir, verb="runs in a folder"
            )
            if reason is not None:
                return reason
        return None
    return None


# --- the summary the card shows --------------------------------------------------------------------------------------

def _bounded(text: str) -> str:
    """``text``, or its first :data:`MAX_SUMMARY_CHARS` characters and how long it was: never a silent cut."""
    if len(text) <= MAX_SUMMARY_CHARS:
        return text
    return f"{text[:MAX_SUMMARY_CHARS]} … (truncated: {len(text)} characters in all)"


def _text_of(value: Any) -> str:
    return value if isinstance(value, str) else ("" if value is None else str(value))


def summary_of(tool_name: Any, tool_input: Any) -> str:
    """The exact command, or the file and the change, as the card shows it (ADR 0019 §3.3).

    A command is the command itself, never a paraphrase. An edit is the file and what changes in it. Any other tool
    is its name and its input as JSON, so the owner always sees what the CLI asked for.
    """
    name = str(tool_name or "").strip()
    data = tool_input if isinstance(tool_input, Mapping) else {}
    if name == "Bash":
        command = _text_of(data.get("command")).strip()
        return _bounded(f"Run: {command}" if command else "Run a command")
    if name in _FILE_TOOLS:
        path = _text_of(data.get("file_path") or data.get("notebook_path") or data.get("path")).strip()
        target = path or "(no file named)"
        if name == "Write":
            content = _text_of(data.get("content"))
            return _bounded(f"Write {target}:\n{content}")
        if name == "MultiEdit":
            edits = data.get("edits")
            lines = [f"Edit {target}:"]
            for edit in edits if isinstance(edits, list) else []:
                if not isinstance(edit, Mapping):
                    continue
                lines.append(f"  replace:\n{_text_of(edit.get('old_string'))}")
                lines.append(f"  with:\n{_text_of(edit.get('new_string'))}")
            return _bounded("\n".join(lines))
        if name == "NotebookEdit":
            source = _text_of(data.get("new_source"))
            return _bounded(f"Edit notebook {target}:\n{source}")
        old = _text_of(data.get("old_string"))
        new = _text_of(data.get("new_string"))
        return _bounded(f"Edit {target}:\n  replace:\n{old}\n  with:\n{new}")
    if name in ("Read", "Glob", "Grep"):
        detail = _text_of(data.get("file_path") or data.get("pattern") or data.get("path")).strip()
        return _bounded(f"{name} {detail}".strip())
    try:
        rendered = json.dumps(dict(data), ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        rendered = str(data)
    return _bounded(f"{name or 'A tool'}: {rendered}")


# --- the requests ----------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _moment(clock: Callable[[], Any] | None = None) -> datetime:
    """The clock's answer as an aware UTC datetime; a naive one is read as UTC."""
    value = (clock or _utcnow)()
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return _utcnow()


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _parse(value: Any) -> datetime | None:
    """A stored timestamp as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(text, STAMP_FORMAT)
        except ValueError:
            return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def new_request_id(moment: datetime | None = None) -> str:
    """The id of one card: the moment it was made and a random tail, so two cards never collide."""
    stamp = (moment or _utcnow()).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"PERM-{stamp}-{secrets.token_hex(4)}"


def _home_of(db_path: Path, app_home: Path | None) -> Path:
    return Path(app_home) if app_home is not None else Path(db_path).parent.parent


def _row_document(row: Mapping[str, Any] | sqlite3.Row) -> dict[str, Any]:
    """One stored request as the card reads it.

    ``nonce`` is what the answer must carry, so the card carries it: the owner's answer names the card it saw, and a
    replay or another tab's answer is refused. ``input`` is the tool's input as the CLI sent it, which is what an
    allow answers back as ``updatedInput``.

    ``turn_ended_at`` is when the card's turn ended, and ``None`` while it runs: a waiting card of an ended turn is
    the one the owner may still allow, and allowing it starts a continuation turn (ADR 0020 §3). ``continuation_turn_id``
    is the turn that approval started, ``consumed_at`` when that turn used it, and ``locked_reason`` why Auto asked
    (ADR 0020 §2).

    ``row`` is a ``sqlite3.Row`` from a query or the mapping :func:`record_request` built, so it is read as a mapping
    first: a ``sqlite3.Row`` has no ``.get``.
    """
    data = dict(row)
    return {
        "request_id": str(data.get("request_id") or ""),
        "turn_id": str(data.get("turn_id") or ""),
        "session_id": str(data.get("session_id") or ""),
        "tool_name": str(data.get("tool_name") or ""),
        "summary": str(data.get("summary") or ""),
        "input": _input_of(data),
        "nonce": str(data.get("nonce") or ""),
        "status": str(data.get("status") or ""),
        "scope": str(data.get("scope") or "") or None,
        "answered_by": str(data.get("answered_by") or "") or None,
        "created_at": str(data.get("created_at") or ""),
        "answered_at": str(data.get("answered_at") or "") or None,
        "expires_at": str(data.get("expires_at") or ""),
        "turn_ended_at": str(data.get("turn_ended_at") or "") or None,
        "continuation_turn_id": str(data.get("continuation_turn_id") or "") or None,
        "consumed_at": str(data.get("consumed_at") or "") or None,
        "locked_reason": str(data.get("locked_reason") or "") or None,
        "wait_started_at": str(data.get("wait_started_at") or "") or None,
        "wait_ended_at": str(data.get("wait_ended_at") or "") or None,
    }


def _input_of(row: Mapping[str, Any]) -> dict[str, Any]:
    """The input of one request: the parsed one a document carries, else the stored column."""
    value = row.get("input")
    if isinstance(value, Mapping):
        return dict(value)
    try:
        parsed = json.loads(str(row.get("input_json") or "{}"))
    except (TypeError, ValueError):
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def get_request(db_path: Path | str, request_id: Any) -> dict[str, Any] | None:
    """One stored request, or ``None`` when the id names none."""
    key = str(request_id or "").strip()
    if not key:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM advisor_permission_requests WHERE request_id=?", (key,)
        ).fetchone()
    return _row_document(row) if row is not None else None


def list_requests(
    db_path: Path | str,
    *,
    turn_id: str | None = None,
    waiting_only: bool = False,
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> list[dict[str, Any]]:
    """The cards: one turn's requests, or every waiting one, newest first (ADR 0019 §3.3).

    A request past its ``[advisor] card_expiry`` is marked ``expired`` before the answer is built, so a card that
    waited too long never shows as waiting (ADR 0020 §4).
    """
    expire_due(db_path, clock=clock, app_home=app_home)
    query = "SELECT * FROM advisor_permission_requests"
    clauses: list[str] = []
    params: list[Any] = []
    if turn_id:
        clauses.append("turn_id=?")
        params.append(str(turn_id))
    if waiting_only:
        clauses.append("status=?")
        params.append(STATUS_WAITING)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY created_at DESC, request_id DESC"
    with _connect(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
    return [_row_document(row) for row in rows]


def waiting_cards_of_ended_turns(
    db_path: Path | str, *, clock: Callable[[], Any] | None = None, app_home: Path | None = None
) -> list[dict[str, Any]]:
    """Every waiting card whose turn ended, newest first (ADR 0020 §3-§4).

    These are the cards the owner may still answer: allowing one starts a continuation turn, and denying one starts
    nothing. The alerts list and the panel both read them.
    """
    expire_due(db_path, clock=clock, app_home=app_home)
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                """SELECT * FROM advisor_permission_requests
                    WHERE status=? AND turn_ended_at IS NOT NULL
                    ORDER BY created_at DESC, request_id DESC""",
                (STATUS_WAITING,),
            ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [_row_document(row) for row in rows]


def turn_allowed_tool(db_path: Path | str, turn_id: str, tool_name: str) -> dict[str, Any] | None:
    """The answer that allowed ``tool_name`` for the rest of ``turn_id``, or ``None`` when there is none.

    A tool the owner allowed "for the rest of this turn" is allowed at once for every later request of the same turn,
    and the request is still recorded (ADR 0019 §3.3).
    """
    with _connect(db_path) as conn:
        row = conn.execute(
            """SELECT * FROM advisor_permission_requests
                WHERE turn_id=? AND tool_name=? AND status=? AND scope=?
                ORDER BY answered_at DESC, created_at DESC LIMIT 1""",
            (str(turn_id), str(tool_name), STATUS_ALLOWED, SCOPE_TURN),
        ).fetchone()
    return _row_document(row) if row is not None else None


def record_request(
    db_path: Path | str,
    *,
    turn_id: str,
    session_id: str,
    tool_name: str,
    tool_input: Any,
    status: str = STATUS_WAITING,
    scope: str | None = None,
    answered_by: str | None = None,
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
    request_id: str | None = None,
    nonce: str | None = None,
    expiry_seconds: int | None = None,
    locked_reason: str | None = None,
    continuation_turn_id: str | None = None,
) -> dict[str, Any]:
    """Record one request and answer its row, with the audit event that says it was made (ADR 0019 §3.3).

    ``status`` is ``waiting`` for a card the owner must answer, and ``allowed`` for a tool the owner already allowed
    for the rest of the turn, or for the one action a continuation turn was started for: those are recorded and
    answered at once, so the record shows every request the CLI made whatever the owner's earlier answer was.

    ``expiry_seconds`` is how long the card waits for the owner (ADR 0020 §4): ``None`` is ``never``, and the row's
    ``expires_at`` is then empty, so nothing ever expires it. ``locked_reason`` is why Auto asked (ADR 0020 §2), and
    ``continuation_turn_id`` is the turn an approval started.
    """
    moment = _moment(clock)
    key = str(request_id or new_request_id(moment))
    token = str(nonce or secrets.token_hex(16))
    summary = summary_of(tool_name, tool_input)
    try:
        payload = json.dumps(tool_input if isinstance(tool_input, Mapping) else {}, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        payload = "{}"
    row = {
        "request_id": key,
        "turn_id": str(turn_id),
        "session_id": str(session_id),
        "tool_name": str(tool_name or ""),
        "input_json": payload,
        "summary": summary,
        "nonce": token,
        "status": str(status),
        "scope": scope,
        "answered_by": answered_by,
        "created_at": _iso(moment),
        "answered_at": _iso(moment) if status != STATUS_WAITING else None,
        "expires_at": (
            _iso(moment + timedelta(seconds=int(expiry_seconds))) if expiry_seconds is not None else ""
        ),
        "locked_reason": str(locked_reason or "") or None,
        "continuation_turn_id": str(continuation_turn_id or "") or None,
    }
    with _connect(db_path) as conn:
        conn.execute(
            """INSERT INTO advisor_permission_requests(
                   request_id, turn_id, session_id, tool_name, input_json, summary, nonce, status, scope,
                   answered_by, created_at, answered_at, expires_at, locked_reason, continuation_turn_id)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                row["request_id"], row["turn_id"], row["session_id"], row["tool_name"], row["input_json"],
                row["summary"], row["nonce"], row["status"], row["scope"], row["answered_by"],
                row["created_at"], row["answered_at"], row["expires_at"], row["locked_reason"],
                row["continuation_turn_id"],
            ),
        )
        _record_event(
            conn,
            EVENT_REQUESTED,
            details={
                "request_id": row["request_id"],
                "turn_id": row["turn_id"],
                "session_id": row["session_id"],
                "tool_name": row["tool_name"],
                "status": row["status"],
                "scope": row["scope"],
                "expires_at": row["expires_at"],
                "locked_reason": row["locked_reason"],
            },
            jsonl_path=paths.events_log(_home_of(Path(db_path), app_home)),
        )
        conn.commit()
    return _row_document(row)


def _write_conn(db_path: Path | str) -> Any:
    """A connection for one short write transaction, already in ``BEGIN IMMEDIATE`` (ADR 0020 §3).

    The answer to a card and the end of its short wait are written by two processes, so the row, never the clock,
    decides who came first: each write reads the row it changes under the same lock that writes it. The caller
    commits or rolls back and closes the connection; ``BEGIN IMMEDIATE`` takes the write lock at once, so two writers
    queue instead of one silently overwriting the other.
    """
    conn = _connect(db_path)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    return conn


def _end_write(conn: Any, committed: bool) -> None:
    """Commit or roll back one :func:`_write_conn` transaction and close it."""
    try:
        conn.execute("COMMIT" if committed else "ROLLBACK")
    except sqlite3.Error:
        pass
    finally:
        conn.close()


def _mark(db_path: Path | str, request_id: str, status: str, *, scope: str | None, answered_by: str | None,
          moment: datetime) -> dict[str, Any] | None:
    """Move one waiting request to ``status`` and answer the row exactly as that transaction left it.

    ``None`` when the row was no longer waiting, so a caller never records an answer it did not make.

    The move is one ``BEGIN IMMEDIATE`` transaction: the row is read under the lock that writes it, so the answer and
    the end of a card's short wait are ordered by the two writes and never by two processes' clocks (ADR 0020 §3).
    An answer is recorded no earlier than an end the transaction already finds in the row, so
    :func:`wait_ended_before_answer` always reads the order the writes really had: a card the tool had stopped
    waiting for is answered after that end, and a card answered while the tool still held it is answered before it.

    The row it returns is the committed one, which is why a caller decides from it and never from a later read: the
    tool's own cleanup writes after it sees the answer, and a read taken afterwards would see that write and call an
    answer that came in time a late one.
    """
    conn = _write_conn(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM advisor_permission_requests WHERE request_id=?", (request_id,)
        ).fetchone()
        if row is None or str(row["status"] or "") != STATUS_WAITING:
            _end_write(conn, False)
            return None
        ended = _parse(row["wait_ended_at"])
        answered = moment if ended is None or ended <= moment else ended
        cursor = conn.execute(
            """UPDATE advisor_permission_requests
                  SET status=?, scope=?, answered_by=?, answered_at=?
                WHERE request_id=? AND status=?""",
            (status, scope, answered_by, _iso(answered), request_id, STATUS_WAITING),
        )
        moved = bool(cursor.rowcount)
        _end_write(conn, moved)
        if not moved:
            return None
        marked = dict(row)
        marked.update({"status": status, "scope": scope, "answered_by": answered_by, "answered_at": _iso(answered)})
        return _row_document(marked)
    except BaseException:
        _end_write(conn, False)
        raise


def _end_wait_if_waiting(db_path: Path | str, request_id: str, *, moment: datetime) -> dict[str, Any] | None:
    """Write the end of one card's short wait when the card still waits, and answer the row as it then stands.

    The end of the wait races the owner's answer by nature, so the end is written in one ``BEGIN IMMEDIATE``
    transaction that re-reads the row first (ADR 0020 §3):

    - an answer written first is the row this returns, so the tool hands the CLI that answer and the action runs;
    - the end written first is committed before any later answer reads the row, so that answer sees a wait that had
      already ended and starts a continuation turn instead of the approval being lost.

    The row is read only after the transaction is over, so the caller sees what was really committed either way.
    ``None`` when the row is gone.
    """
    key = str(request_id or "").strip()
    if not key:
        return None
    conn = _write_conn(db_path)
    try:
        row = conn.execute(
            "SELECT status, wait_ended_at FROM advisor_permission_requests WHERE request_id=?", (key,)
        ).fetchone()
        if row is not None and str(row["status"] or "") == STATUS_WAITING and not row["wait_ended_at"]:
            conn.execute(
                """UPDATE advisor_permission_requests SET wait_ended_at=?
                    WHERE request_id=? AND status=? AND wait_ended_at IS NULL""",
                (_iso(moment), key, STATUS_WAITING),
            )
        _end_write(conn, True)
    except BaseException:
        _end_write(conn, False)
        raise
    return get_request(db_path, key)


def _record_expired(
    db_path: Path | str, row: Mapping[str, Any], *, moment: datetime, app_home: Path | None = None
) -> bool:
    """Mark one waiting request ``expired`` and record the answer event that says so (ADR 0020 §4).

    A card that reached its ``[advisor] card_expiry`` is an answer like any other: the owner did not answer it in
    time, so it is a denial, and the audit log says so exactly as it does for a denial the owner gave. ``False`` when
    the row was no longer waiting, so a caller never records an answer it did not make.
    """
    request_id = str(row.get("request_id") or "")
    if not request_id:
        return False
    if _mark(db_path, request_id, STATUS_EXPIRED, scope=None, answered_by=None, moment=moment) is None:
        return False
    with _connect(db_path) as conn:
        _record_event(
            conn,
            EVENT_ANSWERED,
            details={
                "request_id": request_id,
                "turn_id": str(row.get("turn_id") or ""),
                "session_id": str(row.get("session_id") or ""),
                "tool_name": str(row.get("tool_name") or ""),
                "status": STATUS_EXPIRED,
                "scope": None,
                "answered_by": None,
                "reason": "the request expired",
            },
            jsonl_path=paths.events_log(_home_of(Path(db_path), app_home)),
        )
        conn.commit()
    return True


def answer_request(
    db_path: Path | str,
    request_id: Any,
    *,
    decision: Any,
    nonce: Any,
    answered_by: str,
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Answer one card: allow it once, allow it for the rest of the turn, or deny it (ADR 0019 §3.3).

    A card is answered once: a second answer, a replay or a wrong nonce is a :class:`RequestConflict` (``409``), and a
    card past its ``[advisor] card_expiry`` is a :class:`RequestExpired` (``410``). The answer is recorded with the
    audit event that says who gave it.

    A card whose turn ended is answered like any other (ADR 0020 §3): the caller reads ``turn_ended_at`` on the
    answer and starts a continuation turn for an allow, and nothing for a denial.

    The answer returned is the row the answering transaction left, never a later read of it: the permission tool
    writes the end of its short wait as it sees this answer, and a read taken afterwards would make an answer that
    came in time look like one the tool had already stopped waiting for.
    """
    key = str(request_id or "").strip()
    row = get_request(db_path, key)
    if row is None:
        raise PermissionRequestError(f"Unknown permission request '{key}'.", code="unknown")
    if row["status"] == STATUS_EXPIRED:
        raise RequestExpired(f"The permission request '{key}' expired.")
    if row["status"] != STATUS_WAITING:
        raise RequestConflict(f"The permission request '{key}' was already answered.")
    moment = _moment(clock)
    expires = _parse(row["expires_at"])
    if expires is not None and expires <= moment:
        _record_expired(db_path, row, moment=moment, app_home=app_home)
        raise RequestExpired(f"The permission request '{key}' expired.")
    if not hmac.compare_digest(str(row["nonce"]), str(nonce or "")):
        raise RequestConflict(f"The permission request '{key}' was not answered with its own nonce.")
    choice = str(decision or "").strip().lower()
    if choice not in DECISIONS:
        raise PermissionRequestError(
            f"Unknown decision '{decision}': use one of {', '.join(DECISIONS)}.", code="invalid"
        )
    if choice == DECISION_ALLOW_TURN and row.get("locked_reason"):
        # A locked action is never allowed for the rest of the turn (ADR 0020 §2): the owner's "for this turn" would
        # cover every later locked action of the turn too, which is exactly what Auto must keep asking about. The
        # card offers allow-once and deny only, and the server refuses the third answer.
        raise PermissionRequestError(
            "A locked action can be allowed once or denied, not for the rest of the turn.",
            code="invalid",
        )
    allowed = choice in (DECISION_ALLOW_ONCE, DECISION_ALLOW_TURN)
    status = STATUS_ALLOWED if allowed else STATUS_DENIED
    scope = (SCOPE_TURN if choice == DECISION_ALLOW_TURN else SCOPE_ONCE) if allowed else None
    answered = _mark(db_path, key, status, scope=scope, answered_by=str(answered_by), moment=moment)
    if answered is None:
        raise RequestConflict(f"The permission request '{key}' was already answered.")
    with _connect(db_path) as conn:
        _record_event(
            conn,
            EVENT_ANSWERED,
            details={
                "request_id": key,
                "turn_id": answered["turn_id"],
                "session_id": answered["session_id"],
                "tool_name": answered["tool_name"],
                "status": status,
                "scope": scope,
                "answered_by": str(answered_by),
                "turn_ended": bool(answered.get("turn_ended_at")),
            },
            jsonl_path=paths.events_log(_home_of(Path(db_path), app_home)),
        )
        conn.commit()
    return answered


def expire_due(
    db_path: Path | str, *, clock: Callable[[], Any] | None = None, app_home: Path | None = None
) -> int:
    """Mark every waiting request past its ``[advisor] card_expiry`` ``expired``, and answer how many moved.

    Each one is an answer the owner never gave, so each one records the answer event that says it expired, exactly
    as a denial does (ADR 0020 §4). A card whose ``expires_at`` is empty waits for the owner forever: that is what
    ``card_expiry = "never"`` writes.
    """
    moment = _moment(clock)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT request_id, turn_id, session_id, tool_name, expires_at "
            "FROM advisor_permission_requests WHERE status=?",
            (STATUS_WAITING,),
        ).fetchall()
    moved = 0
    for row in rows:
        expires = _parse(row["expires_at"])
        if expires is None or expires > moment:
            continue
        if _record_expired(db_path, dict(row), moment=moment, app_home=app_home):
            moved += 1
    return moved


def deny_request(
    db_path: Path | str,
    request_id: Any,
    *,
    reason: str = "the turn ended",
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> bool:
    """Deny one waiting card, and record the answer event that says why (ADR 0019 §3.3).

    ``False`` when the row was no longer waiting, so a caller never records an answer it did not make. Stopping a
    turn and a request that arrives after its turn is gone both deny this way (ADR 0020 §4).
    """
    key = str(request_id or "").strip()
    if not key:
        return False
    row = get_request(db_path, key)
    if row is None:
        return False
    moment = _moment(clock)
    if _mark(db_path, key, STATUS_DENIED, scope=None, answered_by=None, moment=moment) is None:
        return False
    with _connect(db_path) as conn:
        _record_event(
            conn,
            EVENT_ANSWERED,
            details={
                "request_id": key,
                "turn_id": str(row.get("turn_id") or ""),
                "session_id": str(row.get("session_id") or ""),
                "tool_name": str(row.get("tool_name") or ""),
                "status": STATUS_DENIED,
                "scope": None,
                "answered_by": None,
                "reason": str(reason),
            },
            jsonl_path=paths.events_log(_home_of(Path(db_path), app_home)),
        )
        conn.commit()
    return True


def deny_waiting(
    db_path: Path | str,
    turn_id: str,
    *,
    reason: str = "the turn ended",
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> int:
    """Deny every card of one turn that is still waiting, and answer how many moved.

    Stopping a turn calls this (ADR 0020 §4): stopping is the owner's answer, so its cards are denied. A turn that
    merely ends does not: its cards stay waiting, and the owner may still allow one (ADR 0020 §3). A database that
    predates the table has no card to deny, so a turn that ends on one is not an error.
    """
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                "SELECT request_id FROM advisor_permission_requests WHERE turn_id=? AND status=?",
                (str(turn_id), STATUS_WAITING),
            ).fetchall()
    except sqlite3.OperationalError:
        return 0
    moved = 0
    for row in rows:
        if deny_request(db_path, str(row["request_id"]), reason=reason, clock=clock, app_home=app_home):
            moved += 1
    return moved


def _notify_waiting_card(db_path: Path | str, card: Mapping[str, Any], *, clock: Callable[[], Any] | None) -> None:
    """Record one waiting card of an ended turn as a notification, once (ADR 0020 §4).

    The notification is the program's own outbox row, so a webhook the owner set carries it off the machine. A
    notification that cannot be written never fails the turn or the Engine that raised it.
    """
    from agi_maestro import notifications

    summary = str(card.get("summary") or "").strip()
    first_line = summary.splitlines()[0] if summary else ""
    try:
        notifications.notify(
            db_path,
            event=notifications.PERMISSION_WAITING,
            project_key=str(card.get("session_id") or "advisor"),
            severity=notifications.WARNING,
            title=(
                "The advisor is waiting for the owner's answer to a permission card: "
                f"{first_line[:120] or 'the card names no action'}"
            ),
            ids={
                "request_id": str(card.get("request_id") or ""),
                "turn_id": str(card.get("turn_id") or ""),
            },
            payload={"tool_name": str(card.get("tool_name") or "")},
            now=_moment(clock),
        )
    except Exception:  # noqa: BLE001 - a notification never fails the work that raised it
        return


def mark_turn_ended(
    db_path: Path | str,
    turn_id: str,
    *,
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> list[dict[str, Any]]:
    """Mark every waiting card of one turn as a card of an ended turn, and answer the cards that moved.

    A card whose turn ended is not a denial (ADR 0020 §3): it keeps waiting for the owner, and allowing it later
    starts a continuation turn. The moment is recorded once per card, so a second call moves nothing, and the audit
    log says when the turn ended. Each card that moved is recorded as a notification once (ADR 0020 §4), so a webhook
    the owner set carries it off the machine. A database that predates the table has no card to mark.
    """
    moment = _moment(clock)
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                "SELECT request_id, turn_id, session_id, tool_name FROM advisor_permission_requests "
                "WHERE turn_id=? AND status=? AND turn_ended_at IS NULL",
                (str(turn_id), STATUS_WAITING),
            ).fetchall()
    except sqlite3.OperationalError:
        return []
    moved: list[dict[str, Any]] = []
    for row in rows:
        request_id = str(row["request_id"])
        with _connect(db_path) as conn:
            cursor = conn.execute(
                "UPDATE advisor_permission_requests SET turn_ended_at=? "
                "WHERE request_id=? AND status=? AND turn_ended_at IS NULL",
                (_iso(moment), request_id, STATUS_WAITING),
            )
            if not cursor.rowcount:
                conn.commit()
                continue
            _record_event(
                conn,
                EVENT_TURN_ENDED,
                details={
                    "request_id": request_id,
                    "turn_id": str(row["turn_id"]),
                    "session_id": str(row["session_id"]),
                    "tool_name": str(row["tool_name"]),
                },
                jsonl_path=paths.events_log(_home_of(Path(db_path), app_home)),
            )
            conn.commit()
        stored = get_request(db_path, request_id)
        if stored is not None:
            moved.append(stored)
            _notify_waiting_card(db_path, stored, clock=clock)
    return moved


def mark_all_turns_ended(
    db_path: Path | str,
    *,
    clock: Callable[[], Any] | None = None,
    app_home: Path | None = None,
) -> list[dict[str, Any]]:
    """Mark every waiting card as a card of an ended turn, and answer the cards that moved.

    An Engine (re)start calls this (ADR 0020 §4): the CLI process of a running turn ends with the Engine, so its
    waiting cards become cards of an ended turn, and the owner may still answer them. Nothing is denied.
    """
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                "SELECT DISTINCT turn_id FROM advisor_permission_requests WHERE status=? AND turn_ended_at IS NULL",
                (STATUS_WAITING,),
            ).fetchall()
    except sqlite3.OperationalError:
        return []
    moved: list[dict[str, Any]] = []
    for row in rows:
        moved.extend(mark_turn_ended(db_path, str(row["turn_id"]), clock=clock, app_home=app_home))
    return moved


def turn_wait_seconds(
    db_path: Path | str, turn_id: str, *, clock: Callable[[], Any] | None = None
) -> float:
    """How long one turn's cards have waited for the owner, in seconds (ADR 0020 §5).

    The turn's deadline grows by this, so the time the advisor spent waiting for a card is not time it could have
    worked. A wait that is still running counts up to now, so a turn that is waiting right now is not timed out
    underneath the card.

    Both bounds are the ADR's own: one card waits at most :data:`CARD_SHORT_WAIT_SECONDS`, and a turn spends at most
    :data:`MAX_SHORT_WAITS_PER_TURN` of them. A row whose ``wait_ended_at`` was never written — the permission tool's
    process died before it recorded the end — therefore cannot push the deadline forward forever. ``clock`` is the
    seam a test drives that with; the turn itself reads the real one.
    """
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                "SELECT wait_started_at, wait_ended_at FROM advisor_permission_requests WHERE turn_id=?",
                (str(turn_id),),
            ).fetchall()
    except sqlite3.OperationalError:
        return 0.0
    total = 0.0
    now = _moment(clock)
    for row in rows:
        started = _parse(row["wait_started_at"])
        if started is None:
            continue
        ended = _parse(row["wait_ended_at"]) or now
        total += min(float(CARD_SHORT_WAIT_SECONDS), max(0.0, (ended - started).total_seconds()))
    return min(total, float(MAX_SHORT_WAITS_PER_TURN * CARD_SHORT_WAIT_SECONDS))


def turn_card_count(db_path: Path | str, turn_id: str) -> int:
    """How many short waits one turn has spent, so they stay bounded (ADR 0020 §5).

    Only a card that actually waited counts: a request Auto allowed at once, and one the owner allowed for the rest
    of the turn, never waited for the owner, so neither spends one of the turn's ten waits.
    """
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM advisor_permission_requests WHERE turn_id=? AND wait_started_at IS NOT NULL",
                (str(turn_id),),
            ).fetchone()
    except sqlite3.OperationalError:
        return 0
    return int(row[0] or 0) if row is not None else 0


def record_wait_start(
    db_path: Path | str, request_id: Any, *, clock: Callable[[], Any] | None = None
) -> None:
    """Record that the permission tool started waiting for this card (ADR 0020 §5)."""
    key = str(request_id or "").strip()
    if not key:
        return
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE advisor_permission_requests SET wait_started_at=? WHERE request_id=?",
            (_iso(_moment(clock)), key),
        )
        conn.commit()


def record_wait_end(
    db_path: Path | str, request_id: Any, *, clock: Callable[[], Any] | None = None
) -> None:
    """Record that the permission tool stopped waiting for this card (ADR 0020 §5).

    The first end wins: the end the tool wrote when its two minutes were over is the one an answer given afterwards
    is compared with (:func:`wait_ended_before_answer`), so the cleanup that runs as the tool returns never moves it
    later and never turns an answer that came too late into one that came in time.

    Only a card that still waits gets an end. A card already answered was answered while the tool held it — the tool
    is writing this end because it saw that very answer — so writing one would say the answer came after the wait,
    which is the one order that starts a continuation turn for an action the CLI is running already.
    """
    key = str(request_id or "").strip()
    if not key:
        return
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE advisor_permission_requests SET wait_ended_at=? "
            "WHERE request_id=? AND status=? AND wait_ended_at IS NULL",
            (_iso(_moment(clock)), key, STATUS_WAITING),
        )
        conn.commit()


def canonical_input(tool_input: Any) -> str:
    """One tool input as the string two requests are compared with (ADR 0020 §3).

    The continuation turn allows the one request whose tool and input are the ones the owner approved, so the
    comparison is on the input's canonical JSON: the same keys in the same order, whatever order the CLI sent them.
    """
    try:
        return json.dumps(
            dict(tool_input) if isinstance(tool_input, Mapping) else {}, ensure_ascii=False, sort_keys=True
        )
    except (TypeError, ValueError):
        return "{}"


def wait_ended_before_answer(row: Mapping[str, Any]) -> bool:
    """Whether the permission tool had already stopped waiting when the card was answered (ADR 0020 §3).

    A card answered inside its short wait is answered by the tool itself: it reads the answer from the database and
    hands the allow to the CLI, which runs the action, so no continuation turn is needed. A card answered after the
    tool stopped waiting has no CLI left to run it, so the allow starts a continuation turn. The two are told apart
    by the order of the two moments: the tool records ``wait_ended_at`` after it sees the answer, so a wait that
    ended *after* the answer is the tool that is still holding it.
    """
    ended = _parse(row.get("wait_ended_at"))
    if ended is None:
        return False
    answered = _parse(row.get("answered_at"))
    return answered is None or ended <= answered


def pending_approval(
    db_path: Path | str, turn_id: str, tool_name: Any, tool_input: Any
) -> dict[str, Any] | None:
    """The approval a continuation turn may use for this request, or ``None`` (ADR 0020 §3).

    A continuation turn is started for one allowed card, and the permission tool allows exactly that request once:
    the same tool and the same canonical input, in the turn the approval named, and not yet consumed.
    """
    try:
        with _connect(db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM advisor_permission_requests "
                "WHERE continuation_turn_id=? AND status=? AND consumed_at IS NULL",
                (str(turn_id), STATUS_ALLOWED),
            ).fetchall()
    except sqlite3.OperationalError:
        return None
    wanted = canonical_input(tool_input)
    for row in rows:
        if str(row["tool_name"]) != str(tool_name or ""):
            continue
        if canonical_input(_input_of(dict(row))) != wanted:
            continue
        return _row_document(row)
    return None


def consume_approval(
    db_path: Path | str, request_id: Any, *, clock: Callable[[], Any] | None = None
) -> bool:
    """Mark one approval used, so the continuation turn allows it once and no more (ADR 0020 §3)."""
    key = str(request_id or "").strip()
    if not key:
        return False
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE advisor_permission_requests SET consumed_at=? WHERE request_id=? AND consumed_at IS NULL",
            (_iso(_moment(clock)), key),
        )
        conn.commit()
        return bool(cursor.rowcount)


def link_continuation(
    db_path: Path | str, request_id: Any, turn_id: Any, *, clock: Callable[[], Any] | None = None
) -> bool:
    """Record the continuation turn an allowed card started (ADR 0020 §3)."""
    key = str(request_id or "").strip()
    if not key:
        return False
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE advisor_permission_requests SET continuation_turn_id=? WHERE request_id=?",
            (str(turn_id or ""), key),
        )
        conn.commit()
        return bool(cursor.rowcount)


def continuation_prompt(row: Mapping[str, Any]) -> str:
    """The prompt of a continuation turn: the action the owner approved, and what to do about it (ADR 0020 §3).

    It names the approved action exactly, tells the advisor to check that the situation is still the one it asked
    about, and then to do exactly that action or say why it did not. The permission tool allows that one request
    without a new card, so the advisor must not ask again.
    """
    summary = str(row.get("summary") or "").strip() or summary_of(row.get("tool_name"), _input_of(dict(row)))
    tool_name = str(row.get("tool_name") or "").strip() or "the tool"
    return (
        "The owner has now approved the action you asked for, once:\n\n"
        f"```\n{summary}\n```\n\n"
        f"It is the `{tool_name}` request you made in an earlier turn of this conversation, and it has not run yet. "
        "First check that the situation is still the one you asked about: read what you need, and compare it with "
        "what you saw then. If it is, do exactly that action now, once, and nothing else. If it is not, do not run "
        "it: say what changed and why you did not. The program allows this one request without a new card; do not "
        "ask for it again."
    )


def record_turn_context(
    db_path: Path | str,
    *,
    turn_id: str,
    session_id: str,
    mode: Any,
    workspace: Iterable[Any] = (),
    card_expiry: Any = DEFAULT_CARD_EXPIRY,
    clock: Callable[[], Any] | None = None,
) -> None:
    """Record the mode, the workspace and the card expiry one panel turn runs with (ADR 0020 §1-§4).

    The CLI's permission tool runs in another process, and it decides what Auto asks for from the turn's own values:
    a configuration change made while the turn runs cannot move it, exactly as the turn's own mode cannot.
    """
    name = normalize_mode(mode) or MODE_READ
    folders = [str(folder) for folder in workspace or ()]
    with _connect(db_path) as conn:
        conn.execute(
            """INSERT OR REPLACE INTO advisor_turn_context(
                   turn_id, session_id, permission_mode, workspace_json, card_expiry, created_at)
               VALUES(?, ?, ?, ?, ?, ?)""",
            (
                str(turn_id),
                str(session_id),
                name,
                json.dumps(folders, ensure_ascii=False),
                normalize_card_expiry(card_expiry) or DEFAULT_CARD_EXPIRY,
                _iso(_moment(clock)),
            ),
        )
        conn.commit()


def turn_context(db_path: Path | str, turn_id: str) -> dict[str, Any] | None:
    """The mode, the workspace and the card expiry one panel turn runs with, or ``None`` (ADR 0020 §1-§4).

    ``None`` is a turn the program did not record: the permission tool then asks the owner, which is the fail-closed
    answer.
    """
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT * FROM advisor_turn_context WHERE turn_id=?", (str(turn_id),)
            ).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    data = dict(row)
    try:
        folders = json.loads(str(data.get("workspace_json") or "[]"))
    except (TypeError, ValueError):
        folders = []
    return {
        "turn_id": str(data.get("turn_id") or ""),
        "session_id": str(data.get("session_id") or ""),
        "mode": normalize_mode(data.get("permission_mode")) or MODE_READ,
        "workspace": [str(item) for item in folders] if isinstance(folders, list) else [],
        "card_expiry": normalize_card_expiry(data.get("card_expiry")) or DEFAULT_CARD_EXPIRY,
    }


def forget_turn_context(db_path: Path | str, turn_id: str) -> None:
    """Remove one turn's context, which its end does: the turn's cards are the record that outlives it."""
    try:
        with _connect(db_path) as conn:
            conn.execute("DELETE FROM advisor_turn_context WHERE turn_id=?", (str(turn_id),))
            conn.commit()
    except sqlite3.OperationalError:
        return


def wait_for_card(
    db_path: Path | str,
    request_id: str,
    *,
    clock: Callable[[], Any] | None = None,
    sleep: Callable[[float], None] | None = None,
    monotonic: Callable[[], float] | None = None,
    poll_seconds: float = PERMISSION_POLL_SECONDS,
    timeout_seconds: int = CARD_SHORT_WAIT_SECONDS,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Wait the short wait for the owner's answer to one card, and answer the row as it stands (ADR 0020 §3).

    The tool polls the database, so the answer may come from another process: the GUI's route writes it. The wait is
    :data:`CARD_SHORT_WAIT_SECONDS` and no longer: when it passes, the row is still ``waiting`` and the caller answers
    the CLI with the denial of §3, so the advisor goes on working and the card waits for the owner. A card another
    caller denied (the turn stopped) ends the wait at once, and a card past its ``card_expiry`` closes expired.
    ``clock``, ``sleep`` and ``monotonic`` are the seams a test drives two minutes with: the first two are the wall
    clock the expiry is read from, and the third is the elapsed time the short wait is measured in.

    The two minutes are not read from the clock alone: an answer that arrives at the very moment they are over is
    decided by the row, in one ``BEGIN IMMEDIATE`` transaction (:func:`_end_wait_if_waiting`). An answer written first
    is handed to the CLI as it is; the end written first is committed before any later answer, so that answer starts
    a continuation turn instead of the approved action being dropped.
    """
    pause = sleep or time.sleep
    elapsed = monotonic or time.monotonic
    deadline = elapsed() + max(1, int(timeout_seconds))
    while True:
        row = get_request(db_path, request_id)
        if row is None:
            return {
                "request_id": str(request_id), "status": STATUS_DENIED, "scope": None,
                "answered_by": None, "answered_at": None, "expires_at": "",
            }
        if row["status"] != STATUS_WAITING:
            return row
        moment = _moment(clock)
        expires = _parse(row["expires_at"])
        if expires is not None and expires <= moment:
            _record_expired(db_path, row, moment=moment, app_home=app_home)
            return get_request(db_path, request_id) or row
        if elapsed() >= deadline:
            # The short wait is over. The end is written (and the row re-read) in one immediate transaction, so an
            # answer that landed at the same moment is the one the CLI gets, never a denial that drops it.
            return _end_wait_if_waiting(db_path, request_id, moment=moment) or row
        pause(max(0.01, float(poll_seconds)))


def allowed_input(row: Mapping[str, Any]) -> dict[str, Any]:
    """The ``updatedInput`` of an allow: the input the CLI asked with, unchanged."""
    return _input_of(row)


def deny_answer(message: str) -> dict[str, Any]:
    """The answer of a denial, in Claude Code's permission-prompt-tool contract."""
    return {"behavior": "deny", "message": str(message)}


def allow_answer(tool_input: Any) -> dict[str, Any]:
    """The answer of an allow, in Claude Code's permission-prompt-tool contract."""
    return {"behavior": "allow", "updatedInput": dict(tool_input) if isinstance(tool_input, Mapping) else {}}


def answer_for(row: Mapping[str, Any]) -> dict[str, Any]:
    """The tool's answer for one answered row: an allow with its input, or a denial with its reason."""
    status = str(row.get("status") or "")
    if status == STATUS_ALLOWED:
        return allow_answer(_input_of(row))
    if status == STATUS_EXPIRED:
        return deny_answer(EXPIRED_DENIAL)
    if status == STATUS_WAITING:
        # The short wait passed without an answer: the action did not run, and the card waits for the owner.
        return deny_answer(SHORT_WAIT_DENIAL)
    return deny_answer(DENIED_DENIAL)


def environment_overrides() -> dict[str, str]:
    """The environment an acting turn runs with, whatever the CLI's own defaults are.

    ``CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD`` is off, so no listed folder's ``CLAUDE.md`` is loaded: the
    advisor's instructions are the program's own, never a repository's (ADR 0019 §3.2).
    """
    return {"CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD": "0"}


def os_user() -> str:
    """The operating-system user an answer is recorded as ``answered_by`` with."""
    import getpass

    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - a user name that cannot be read is still a name
        return os.environ.get("USERNAME") or os.environ.get("USER") or "owner"
