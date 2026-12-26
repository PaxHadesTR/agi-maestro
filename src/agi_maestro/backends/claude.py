"""The ``claude`` backend: the Claude Code CLI behind the backend interface (ADR 0011 §1, ADR 0012 §2, ADR 0023).

The backend runs two kinds of task (ADR 0023 §1-§2):

- **read-only**, the mode a probe, a gate run and every read-only pipeline pass needs: the file tools that only read
  (``Read``, ``Grep``, ``Glob``) and nothing else — no edit, no shell, no web, no subagent and no MCP tool;
- **write**, a fix the regular workers could not make, escalated to the advisor's vendor: the file tools only, with
  ``--add-dir`` limited to the request's ``cwd`` (ADR 0012 §2).

Read-only mode is what makes the claude models measurable (``model_probes.read_only_dispatchable``): a backend that
refuses every read-only request could never pass the two-call gate. So they rank with every other candidate in the
CRITICAL and CATASTROPHIC tiers, and spill over on quota in ENTRY and STANDARD (ADR 0023 §1).

The CLI has no model list command, so the aliases ``opus``, ``sonnet`` and ``haiku`` are offered and the exact model id
is attested from the stream (``CLI_STREAM``). It has no native schema output either: a schema request is answered in
the result text, which the backend parses for the dispatcher to validate. Every external effect is injectable, so
tests never start ``claude``.

What the CLI gives away without a model call is read here too: ``auth status`` answers the login and the plan in one
JSON document (the account's e-mail and organisation are never read out of it), the first line of a one-shot stream
names the model behind an alias (``resolve_model_ids``, killed right after that line), and every run's stream reports
the pool's windows (``quota_windows``), which the recorder stores as quota samples for free.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from agi_maestro import advisor_permissions, model_quota, osplatform
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AdvisorStreamEvent,
    AdvisorSupport,
    AdvisorTurnResult,
    AdvisorTurnStatus,
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    InstructionsMode,
    McpAttach,
    McpAttachData,
    ModelInfo,
    QuotaReading,
    WriteMode,
)
from agi_maestro.redaction import redact_text

NAME = "claude"
FAMILY = "claude"
QUOTA_POOL = "claude"
QUOTA_SOURCE = "claude"
VERSION_TIMEOUT_SECONDS = 10
# How long reading the login state may take: the CLI answers `auth status` in under a second and without a model call,
# so the version's own timeout is enough and a hung CLI is abandoned rather than delaying a discovery.
AUTH_STATUS_TIMEOUT_SECONDS = VERSION_TIMEOUT_SECONDS
# The two windows claude's stream reports, and the labels they carry: `quota_capacity.WINDOW_WORDS` knows both, so the
# dashboard's capacity rule follows them like any other reader's.
STREAM_WINDOWS: tuple[tuple[str, str], ...] = (("five_hour", "5h"), ("seven_day", "weekly"))
# The dispatcher always sets a timeout; this is the fallback for a caller that does not (a test, a script).
DEFAULT_TIMEOUT_SECONDS = 1800
SUBPROCESS_TIMEOUT_GRACE_SECONDS = 60
STDERR_TAIL_CHARS = 2000
ADVISOR_NOTE = "the Claude Code backend runs read-only and write tasks (ADR 0023)"
# The MCP server name of the program's own server. A read-only run loads no MCP server at all
# (``--strict-mcp-config`` without ``--mcp-config``), so the name is here to deny it in the command line too.
MCP_SERVER_NAME = "agi-maestro"

# The CLI has no model list command: these aliases are what ``--model`` accepts, and the stream attests the exact id.
MODEL_ALIASES: tuple[str, ...] = ("opus", "sonnet", "haiku")
# Reading one alias's id: how long that run may take before it is killed (the init line is the first thing the CLI
# prints, so a CLI that prints nothing is a CLI that will not answer), and the prompt it gets. It is killed before it
# sends anything, so the prompt only has to be harmless.
MODEL_ID_TIMEOUT_SECONDS = 20.0
MODEL_ID_PROMPT = "ping"
MODEL_ID_SYSTEM_PROMPT = "Answer with JSON."
# The file tools a write run may use, and the tools it must never have (ADR 0012 §2): no shell, no web, no subagents,
# no notebook edits. ``--strict-mcp-config`` without ``--mcp-config`` loads no MCP server (verified in Claude Code 2.1).
ALLOWED_TOOLS: tuple[str, ...] = ("Read", "Edit", "Write", "Glob", "Grep")
DISALLOWED_TOOLS: tuple[str, ...] = ("Bash", "WebFetch", "WebSearch", "Task", "NotebookEdit")
# The read-only run (ADR 0023 §2): the file tools that only read, and every tool that could change anything denied.
# The names are the CLI's own, the ones the write mode already names; ``Edit``, ``Write`` and ``NotebookEdit`` are the
# file writers, ``Bash`` the shell, ``WebFetch``/``WebSearch`` the network, ``Task`` the subagents, and
# ``mcp__<server>`` every tool of an MCP server (none is loaded either way).
READ_ONLY_ALLOWED_TOOLS: tuple[str, ...] = ("Read", "Grep", "Glob")
READ_ONLY_DISALLOWED_TOOLS: tuple[str, ...] = (
    "Edit",
    "Write",
    "NotebookEdit",
    "Bash",
    "WebFetch",
    "WebSearch",
    "Task",
    f"mcp__{MCP_SERVER_NAME}",
)
# The CLI's own permission mode of a read-only run: nothing is pre-approved but the read tools above, so a tool the
# model tries anyway is refused rather than prompted for (a one-shot run cannot ask the user).
READ_ONLY_PERMISSION_MODE = "default"

# The advisor (ADR 0013 §2-§3): the tools a one-shot turn may use. A one-shot turn cannot ask the user, so it gets
# reading files and AGI Maestro's tools and nothing else.
ADVISOR_ALLOWED_TOOLS: tuple[str, ...] = ("Read", "Glob", "Grep", "mcp__agi-maestro")
# The advisor's permission modes (ADR 0020 §1): the program's mode name -> the CLI's own `--permission-mode` values,
# in preference order. Manual and Auto both run the CLI in its default permission mode, because the program's own
# permission tool decides what runs, not the CLI's mode: `default` is that mode's name, and `manual` is what a CLI
# that does not list `default` calls the same behaviour. Full is the CLI's own bypass, and Read never acts.
ADVISOR_PERMISSION_MODE_VALUES: dict[str, tuple[str, ...]] = {
    "manual": ("default", "manual"),
    "auto": ("default", "manual"),
    "full": ("bypassPermissions",),
}
# The tools an acting turn pre-approves (ADR 0019 §3.1, §3.2): the read tools and the program's own server, and
# nothing else, in every mode. The program's permission tool decides the rest in Manual and Auto, and
# `bypassPermissions` approves everything in Full. A bare `Edit`/`Write` in `--allowedTools` would bypass both the
# workspace scoping and the permission tool, so no file tool is ever pre-approved here.
ADVISOR_ACTING_ALLOWED_TOOLS: tuple[str, ...] = ADVISOR_ALLOWED_TOOLS
# The environment an acting turn runs with (ADR 0019 §3.2): no listed folder's CLAUDE.md is loaded, so the advisor's
# instructions are the program's own and never a repository's.
ADVISOR_ACTING_ENV: dict[str, str] = {"CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD": "0"}
# The flag whose choices say which modes the installed CLI knows, and how long reading its help may take.
PERMISSION_MODE_FLAG = "--permission-mode"
HELP_TIMEOUT_SECONDS = 10
# The CLI's choices are printed as `--permission-mode <mode> (choices: "default", "acceptEdits", ...)`, wrapped over
# as many lines as the terminal needs; the quoted words after `choices:` are the values it accepts.
_CHOICES_RE = re.compile(r"choices:\s*([^)\n]*)", re.IGNORECASE)
_QUOTED_RE = re.compile(r"[\"']([^\"']+)[\"']")
# One option line of a Commander help text: at most a few spaces of indent, an optional short flag, then the long one.
# A continuation line is indented under the description column, so it never matches, and a mention of the flag inside
# another option's description is not an option line either.
_OPTION_LINE_RE = re.compile(r"^\s{0,8}(?:-[A-Za-z0-9],\s*)?--[A-Za-z0-9][A-Za-z0-9-]*")
_PERMISSION_MODE_LINE_RE = re.compile(r"^\s{0,8}(?:-[A-Za-z0-9],\s*)?--permission-mode\b")


def _section_header(line: str) -> bool:
    """Whether a help line opens a new section (``Commands:``, ``Examples:``) rather than continuing a description."""
    return bool(line.strip()) and not line[:1].isspace() and line.rstrip().endswith(":")

_AUTH_ERROR_RE = re.compile(
    r"\b(?:unauthorized|invalid[ _-]?(?:x-)?api[ _-]?key|authentication[ _-]?(?:error|failed)|"
    r"not (?:logged|signed) in|please run /login|oauth token (?:has )?expired|401)\b",
    re.IGNORECASE,
)
_QUOTA_ERROR_RE = re.compile(
    r"\b(?:429|rate[ _-]*limit|too many requests|usage limit|quota|credit balance|"
    r"insufficient[ _-]?(?:quota|credits|funds))\b",
    re.IGNORECASE,
)

WhichFn = Callable[[str], str | None]
Runner = Callable[..., "subprocess.CompletedProcess[str]"]
PopenFactory = Callable[..., Any]


# A repository's `.claude/settings.json` can name hooks, and `claude -p` runs them without the trust question its own
# interface asks: auditing a repository would run that repository's commands. Only the user's own settings count
# (ADR 0026 §2).
OWN_SETTINGS_ONLY: tuple[str, ...] = ("--setting-sources", "user")


def write_command(executable: str | Path, *, prompt: str, alias: str, cwd: Path) -> list[str]:
    """The exact command line of one write dispatch (ADR 0012 §2, ADR 0023 §1).

    ``--permission-mode acceptEdits`` lets the agent edit without a prompt, ``--allowedTools`` is the file tools only,
    ``--disallowedTools`` names the tools that must never be available, ``--add-dir`` is the worktree and nothing else,
    ``--strict-mcp-config`` without ``--mcp-config`` loads no MCP server, and :data:`OWN_SETTINGS_ONLY` keeps the
    repository's own settings out.
    """
    return [
        str(executable),
        "-p",
        prompt,
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        alias,
        "--permission-mode",
        "acceptEdits",
        "--allowedTools",
        *ALLOWED_TOOLS,
        "--disallowedTools",
        *DISALLOWED_TOOLS,
        "--add-dir",
        str(cwd),
        *OWN_SETTINGS_ONLY,
        "--strict-mcp-config",
        "--no-session-persistence",
    ]


def read_only_command(executable: str | Path, *, prompt: str, alias: str, cwd: Path) -> list[str]:
    """The exact command line of one read-only dispatch (ADR 0023 §2).

    The same shape as :func:`write_command`, built the same way: ``--allowedTools`` is the file tools that only read,
    ``--disallowedTools`` names every tool that could write, run a shell, reach the network or spawn a subagent — and
    the program's MCP server, though no MCP server is loaded at all — ``--permission-mode default`` pre-approves
    nothing else, ``--add-dir`` is the request's ``cwd`` and nothing more, ``--strict-mcp-config`` without
    ``--mcp-config`` loads no MCP server, and :data:`OWN_SETTINGS_ONLY` keeps the repository's own settings out.
    """
    return [
        str(executable),
        "-p",
        prompt,
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        alias,
        "--permission-mode",
        READ_ONLY_PERMISSION_MODE,
        "--allowedTools",
        *READ_ONLY_ALLOWED_TOOLS,
        "--disallowedTools",
        *READ_ONLY_DISALLOWED_TOOLS,
        "--add-dir",
        str(cwd),
        *OWN_SETTINGS_ONLY,
        "--strict-mcp-config",
        "--no-session-persistence",
    ]


def alias_of_model_id(model_id: str) -> str:
    """The alias a stream model id belongs to (``claude-opus-4-5-20251101`` -> ``opus``), or ``""`` when unknown.

    The CLI answers with the exact model id, never with the alias it was asked for, so the backend maps it back: a
    stream that names another alias is a substitution, and an id no alias covers is not attested at all. The id has to
    be one of the CLI's own (``claude-…``) and the alias one of its hyphen-separated words, so a provider that happens
    to spell an alias inside another name (``claude-opusque-4``) is not read as that alias.
    """
    low = (model_id or "").strip().lower()
    if not low:
        return ""
    # Bedrock and Vertex put their own words around the id (``us.anthropic.claude-opus-4-5-20251101-v1:0``).
    words = [word for word in re.split(r"[^a-z0-9]+", low) if word]
    if FAMILY not in words:
        return ""
    for alias in MODEL_ALIASES:
        if alias in words:
            return alias
    return ""


def model_id_command(executable: str | Path, alias: str) -> list[str]:
    """The command line that prints one alias's exact model id as its first stream line, for zero tokens.

    The CLI prints its ``system``/``init`` event — the model it resolved the alias to — before it sends a single
    request, so the process is killed right after that line and nothing is spent. Every tool is disabled and no MCP
    server is loaded, so the run could not do anything even if it were left alive.
    """
    return [
        str(executable),
        "-p",
        MODEL_ID_PROMPT,
        "--model",
        alias,
        "--output-format",
        "stream-json",
        "--verbose",
        "--tools",
        "",
        "--system-prompt",
        MODEL_ID_SYSTEM_PROMPT,
        *OWN_SETTINGS_ONLY,
        "--strict-mcp-config",
        "--no-session-persistence",
    ]


def init_model_of_line(line: str) -> str:
    """The model id of one ``stream-json`` line, or ``""`` when the line is not the stream's init event."""
    text = (line or "").strip()
    if not text.startswith("{"):
        return ""
    try:
        event = json.loads(text)
    except ValueError:
        return ""
    if not isinstance(event, Mapping):
        return ""
    if str(event.get("type") or "").strip().lower() != "system":
        return ""
    if str(event.get("subtype") or "").strip().lower() != "init":
        return ""
    return str(event.get("model") or "").strip()


def parse_stream(stdout: str) -> list[dict[str, Any]]:
    """The stream-json events of one run, in order: one JSON object per line, anything else ignored."""
    events: list[dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            event = json.loads(text)
        except ValueError:
            continue
        if isinstance(event, Mapping):
            events.append(dict(event))
    return events


def _as_int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _percent_left(utilization: Any) -> float | None:
    """A window's ``utilization`` (the used share, 0..1) as the percentage left, or ``None`` when it is no number."""
    try:
        used = float(utilization)
    except (TypeError, ValueError):
        return None
    if used != used:  # NaN: a value no window ever reports
        return None
    return round(min(100.0, max(0.0, 100.0 * (1.0 - used))), 1)


def _iso_utc(epoch_seconds: Any) -> str | None:
    """An epoch-seconds reset time as the ISO UTC text a quota sample stores, or ``None`` when it is no number."""
    try:
        seconds = float(epoch_seconds)
    except (TypeError, ValueError):
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def quota_windows(events: Iterable[Mapping[str, Any]]) -> list[QuotaReading]:
    """The quota every ``rate_limit_event`` of one stream reported, one reading per window (zero tokens).

    A claude run prints ``{"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": {"five_hour": {...},
    "seven_day": {...}}}}`` on its own, so the pool's remaining share costs nothing to read. ``utilization`` is the
    used share, so the reading is ``100 * (1 - utilization)`` clamped to 0..100 and rounded to 0.1, and ``resetsAt``
    is kept as ISO UTC. An older CLI prints no ``unifiedWindows`` and then there is nothing to read; a window whose
    values are malformed is skipped, never raised.
    """
    readings: list[QuotaReading] = []
    for event in events or ():
        if not isinstance(event, Mapping):
            continue
        if str(event.get("type") or "").strip().lower() != "rate_limit_event":
            continue
        info = event.get("rate_limit_info")
        windows = info.get("unifiedWindows") if isinstance(info, Mapping) else None
        if not isinstance(windows, Mapping):
            continue
        for key, label in STREAM_WINDOWS:
            window = windows.get(key)
            if not isinstance(window, Mapping):
                continue
            percent = _percent_left(window.get("utilization"))
            if percent is None:
                continue
            readings.append(
                QuotaReading(
                    pool=QUOTA_POOL,
                    percent_left=percent,
                    resets_at=_iso_utc(window.get("resetsAt")),
                    source=model_quota.STREAM_SOURCE,
                    window=label,
                )
            )
    return readings


def stream_quota(stdout: str) -> list[QuotaReading]:
    """The quota a finished one-shot stream reported for free: every ``rate_limit_event`` it printed."""
    return quota_windows(parse_stream(stdout))


class ClaudeStreamReader:
    """One ``stream-json`` line as the GUI's panel shows it (ADR 0018 §4).

    The one-shot command asks for ``--output-format stream-json``, so the answer arrives as an ``assistant`` message
    whose content blocks are text and ``tool_use``; a run that also asks for partial messages (``stream_event``
    ``text_delta``) is read the same way. The reader remembers whether it saw a partial delta, so a stream that
    carries both does not show the same text twice: the deltas win, and the whole message is then only a tool source.

    One message can carry several ``tool_use`` blocks, and each one is a tool call of its own: the event names every
    one of them, so the panel shows one ``tool`` event per call rather than one event with a joined name.

    The final answer is still :func:`parse_advisor_one_shot`'s; this reader only feeds the panel while the turn runs.
    """

    def __init__(self) -> None:
        self._partial = False

    def __call__(self, line: str) -> AdvisorStreamEvent | None:
        text = (line or "").strip()
        if not text.startswith("{"):
            return None
        try:
            event = json.loads(text)
        except ValueError:
            return None
        if not isinstance(event, Mapping):
            return None
        kind = str(event.get("type") or "").strip().lower()
        if kind == "stream_event":
            return self._partial_event(event.get("event"))
        if kind != "assistant":
            return None
        message = event.get("message")
        content = message.get("content") if isinstance(message, Mapping) else None
        deltas: list[str] = []
        tools: list[str] = []
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, Mapping):
                continue
            if block.get("type") == "tool_use":
                name = str(block.get("name") or "")
                if name:
                    tools.append(name)
            elif block.get("type") == "text" and not self._partial:
                deltas.append(str(block.get("text") or ""))
        return AdvisorStreamEvent(text="".join(deltas), tools=tuple(tools))

    def _partial_event(self, event: Any) -> AdvisorStreamEvent | None:
        """One ``stream_event``: a text delta, or the tool a ``tool_use`` block announced."""
        if not isinstance(event, Mapping):
            return None
        kind = str(event.get("type") or "").strip().lower()
        if kind == "content_block_delta":
            delta = event.get("delta")
            if isinstance(delta, Mapping) and str(delta.get("type") or "") == "text_delta":
                self._partial = True
                return AdvisorStreamEvent(text=str(delta.get("text") or ""))
            return None
        if kind == "content_block_start":
            block = event.get("content_block")
            if isinstance(block, Mapping) and block.get("type") == "tool_use":
                name = str(block.get("name") or "")
                return AdvisorStreamEvent(tools=(name,)) if name else None
        return None


def _as_optional_float(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _scrub_stderr_tail(stderr: str) -> str:
    return redact_text((stderr or "").strip())[-STDERR_TAIL_CHARS:]


def classify_error(text: str) -> DispatchStatus | None:
    """The status an auth, rate-limit or usage-limit message maps to, or ``None`` when it is another failure."""
    if _AUTH_ERROR_RE.search(text or ""):
        return DispatchStatus.AUTH_REQUIRED
    if _QUOTA_ERROR_RE.search(text or ""):
        return DispatchStatus.QUOTA_EXHAUSTED
    return None


def parse_auth_status(text: str) -> tuple[bool | None, str | None]:
    """The login state and the plan of ``claude auth status``'s JSON — and nothing else it prints.

    The command also reports the account's e-mail, its organisation, its id and more. None of that is returned, so
    none of it can reach a snapshot, a note or a log: only ``loggedIn`` and the plan (``subscriptionType``, else
    ``planTier``) leave this function. A CLI too old to know the command, a non-JSON answer or an answer without those
    two keys is ``(None, None)`` — the CLI said nothing this program may act on.
    """
    raw = (text or "").strip()
    if not raw:
        return None, None
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, None
    if not isinstance(payload, Mapping):
        return None, None
    logged_in: bool | None = None
    value = payload.get("loggedIn")
    if isinstance(value, bool):
        logged_in = value
    plan: str | None = None
    for key in ("subscriptionType", "planTier"):
        candidate = payload.get(key)
        if isinstance(candidate, str) and candidate.strip():
            plan = candidate.strip()
            break
    return logged_in, plan


def advisor_interactive_command(
    *,
    executable: str | Path,
    model: str | None,
    instructions_text: str,
    instructions_file: Path | None,
    mcp: McpAttachData,
    cwd: Path,
) -> list[str]:
    """``claude --model <alias> --append-system-prompt-file <file> --mcp-config <json-file>`` (ADR 0013 §3).

    No ``--strict-mcp-config`` here: ``chat`` keeps the user's own MCP servers, and the CLI's own permission mode, so
    an irreversible action still asks the user.
    """
    command = [str(executable)]
    if model:
        command += ["--model", model]
    if instructions_file is not None:
        command += ["--append-system-prompt-file", str(instructions_file)]
    if mcp.config_path is not None:
        command += ["--mcp-config", str(mcp.config_path)]
    return command


def advisor_one_shot_command(
    *,
    executable: str | Path,
    model: str | None,
    instructions_text: str,
    instructions_file: Path | None,
    mcp: McpAttachData,
    cwd: Path,
    prompt: str,
) -> list[str]:
    """``claude -p <question> --output-format stream-json --verbose ... --no-session-persistence`` (ADR 0013 §3).

    ``--strict-mcp-config`` keeps the turn to the AGI Maestro server alone, ``--setting-sources user`` keeps the
    settings, hooks and plugins of the repository it is asked in out (ADR 0026 §2), and ``--allowedTools`` keeps it to
    reading files and AGI Maestro's tools: a one-shot turn cannot ask the user, so it gets nothing else. The panel's
    permission tool is on ``--disallowedTools`` in every mode, Read included, so the model can never call it to plant
    a card (ADR 0019 §3.3).
    """
    command = [str(executable), "-p", prompt, "--output-format", "stream-json", "--verbose"]
    if model:
        command += ["--model", model]
    if instructions_file is not None:
        command += ["--append-system-prompt-file", str(instructions_file)]
    if mcp.config_path is not None:
        command += ["--mcp-config", str(mcp.config_path)]
    command += ["--strict-mcp-config", *OWN_SETTINGS_ONLY]
    command += ["--disallowedTools", advisor_permissions.permission_tool_name(mcp.server_name)]
    command += ["--allowedTools", *ADVISOR_ALLOWED_TOOLS, "--no-session-persistence"]
    return command


def acting_allowed_tools(cli_permission_mode: str) -> tuple[str, ...]:
    """The tools an acting turn pre-approves, whatever the CLI's ``--permission-mode`` value is (ADR 0019 §3.1).

    ``advisor_acting_command`` is handed the CLI's value (``default``, ``manual``, ``bypassPermissions``), never the
    program's mode name. The answer is the same for every mode: the read tools and the program's own server. The
    program's permission tool decides the rest in Manual and Auto, and ``bypassPermissions`` approves everything in
    Full, so pre-approving a file tool here would bypass the workspace scoping and the permission tool both.
    """
    return ADVISOR_ACTING_ALLOWED_TOOLS


def advisor_acting_command(
    *,
    executable: str | Path,
    model: str | None,
    instructions_text: str,
    instructions_file: Path | None,
    mcp: McpAttachData,
    cwd: Path,
    prompt: str,
    permission_mode: str,
    workspace: tuple[Path, ...] = (),
    permission_tool: str | None = None,
) -> list[str]:
    """``claude -p <question> ... --setting-sources user --permission-mode <mode> --add-dir <folder>...`` (ADR 0019 §3).

    The acting turn of the GUI's panel. ``cwd`` is the folder the program owns inside the data directory, and every
    folder the owner listed is an ``--add-dir`` and nothing else, so the CLI's own working directory is never a
    repository. ``--setting-sources user`` keeps the turn to the owner's own settings: no project or local settings,
    hooks or plugins of a listed folder are loaded (``--bare`` cannot be used, because it never reads the owner's
    OAuth login). ``--strict-mcp-config`` keeps the MCP servers to the AGI Maestro one, and ``--allowedTools`` is the
    read tools and the program's server in every mode: the program's permission tool decides what else runs in Manual
    and Auto, and ``bypassPermissions`` approves everything in Full. ``--permission-prompt-tool`` is the program's own
    tool in the modes that ask with a card, and the tool is always on ``--disallowedTools`` so the model can never
    call it to plant or answer a card.
    """
    command = [str(executable), "-p", prompt, "--output-format", "stream-json", "--verbose"]
    if model:
        command += ["--model", model]
    if instructions_file is not None:
        command += ["--append-system-prompt-file", str(instructions_file)]
    if mcp.config_path is not None:
        command += ["--mcp-config", str(mcp.config_path)]
    command += ["--strict-mcp-config"]
    for folder in workspace:
        command += ["--add-dir", str(folder)]
    command += OWN_SETTINGS_ONLY
    command += ["--permission-mode", str(permission_mode)]
    if permission_tool:
        command += ["--permission-prompt-tool", str(permission_tool)]
    # Every acting mode denies the tool to the model, Full included: Full asks nothing, so there is no prompt tool to
    # attach, but the model still must never be able to call it.
    command += ["--disallowedTools", str(permission_tool or advisor_permissions.permission_tool_name(mcp.server_name))]
    command += ["--allowedTools", *acting_allowed_tools(str(permission_mode))]
    command += ["--no-session-persistence"]
    return command


def _flag_help_text(lines: list[str], index: int) -> str:
    """One option's whole description block: its own line and every continuation line under it.

    Commander wraps a long description over as many lines as the terminal needs, so the choices of
    ``--permission-mode`` are usually on the lines after the flag, not on it. The block ends at the next option line or
    at a section header, so another option's description is never read as this one's.
    """
    block = [lines[index]]
    for line in lines[index + 1:]:
        if _OPTION_LINE_RE.match(line) or _section_header(line):
            break
        block.append(line)
    return " ".join(part.strip() for part in block if part.strip())


def parse_permission_modes(help_text: str) -> tuple[str, ...]:
    """The values the CLI's ``--permission-mode`` flag lists, from its own ``--help`` text (ADR 0019 §3.1).

    The help prints the flag with its choices, as ``--permission-mode <mode> (choices: "default", "acceptEdits", ...)``,
    wrapped over as many lines as the terminal needs. The flag's whole description block is read, so a wrapped list is
    read whole, and only the block of the option line itself is read, so a help text that mentions another flag's
    choices is never mistaken for this one. A help text that does not name the flag answers nothing, which offers Read
    alone.
    """
    lines = (help_text or "").splitlines()
    for index, line in enumerate(lines):
        if not _PERMISSION_MODE_LINE_RE.match(line):
            continue
        match = _CHOICES_RE.search(_flag_help_text(lines, index))
        if match is None:
            continue
        values = tuple(value.strip() for value in _QUOTED_RE.findall(match.group(1)) if value.strip())
        if not values:
            # A help text that lists the choices without quotes is read the same way.
            values = tuple(part.strip() for part in match.group(1).split(",") if part.strip())
        if values:
            return values
    return ()


def claude_permission_modes(
    executable: str | Path | None,
    *,
    runner: Runner | None = None,
    timeout_seconds: int = HELP_TIMEOUT_SECONDS,
) -> tuple[str, ...]:
    """Ask the installed CLI which ``--permission-mode`` values it knows, and answer them.

    ``claude --help`` is the only way to know: a mode the installed CLI does not list is not offered (ADR 0019 §3.1).
    A CLI that cannot be found, cannot be run or prints no choices answers nothing, so the panel offers Read alone
    instead of passing a flag the CLI would refuse. ``runner`` is the seam a test injects, so no test starts a CLI.
    """
    if executable is None:
        return ()
    run = runner or subprocess.run
    try:
        proc = run(
            [str(executable), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, int(timeout_seconds)),
            shell=False,
            stdin=subprocess.DEVNULL,
            **osplatform.no_window_kwargs(),
        )
    except Exception:  # noqa: BLE001 - a CLI that cannot be asked offers Read alone
        return ()
    return parse_permission_modes(_decode(getattr(proc, "stdout", "")))


def parse_advisor_one_shot(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
    """One ``ask`` run's stream-json as a turn: the result event's text, and every tool the turn used.

    The stream shows a tool call as a ``tool_use`` block of an ``assistant`` message, so those are the calls the turn
    records; the answer is the ``result`` event's ``result``, never the raw stream.
    """
    events = parse_stream(stdout)
    tool_calls: list[dict[str, Any]] = []
    result_event: dict[str, Any] | None = None
    for event in events:
        kind = str(event.get("type") or "").strip().lower()
        if kind == "assistant":
            message = event.get("message")
            content = message.get("content") if isinstance(message, Mapping) else None
            for block in content if isinstance(content, list) else []:
                if isinstance(block, Mapping) and block.get("type") == "tool_use":
                    tool_calls.append({"name": str(block.get("name") or ""), "input": block.get("input")})
        elif kind == "result":
            result_event = event
    calls = tuple(tool_calls)
    if result_event is None:
        message = (
            f"claude exited with {returncode} and printed no result event"
            if returncode != 0
            else "claude printed no result event"
        )
        return AdvisorTurnResult(status=AdvisorTurnStatus.FAILED, tool_calls=calls,
                                 error=redact_text(message))
    answer = str(result_event.get("result") or "")
    cost_usd = _as_optional_float(result_event.get("total_cost_usd"))
    usage = result_event.get("usage")
    usage = usage if isinstance(usage, Mapping) else {}
    input_tokens = _as_int(usage.get("input_tokens"))
    output_tokens = _as_int(usage.get("output_tokens"))
    thinking_tokens = _as_int(usage.get("thinking_tokens") or usage.get("reasoning_tokens"))
    total_tokens = _as_int(usage.get("total_tokens")) or (input_tokens + output_tokens + thinking_tokens)
    subtype = str(result_event.get("subtype") or "").strip().lower()
    if bool(result_event.get("is_error")) or (subtype and subtype != "success") or returncode != 0:
        detail = (
            redact_text(answer)
            or _scrub_stderr_tail(stderr)
            or f"claude reported '{subtype or 'error'}'"
        )
        return AdvisorTurnResult(
            status=AdvisorTurnStatus.FAILED,
            answer=answer,
            tool_calls=calls,
            cost_usd=cost_usd,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=total_tokens,
            error=detail,
        )
    return AdvisorTurnResult(
        status=AdvisorTurnStatus.OK,
        answer=answer,
        tool_calls=calls,
        cost_usd=cost_usd,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
    )


class ClaudeBackend(Backend):
    """The Claude Code CLI: read-only and write dispatch, ranked with the other candidates (ADR 0023)."""

    name = NAME
    # The refs are aliases: `claude:opus` is whatever model the CLI maps `opus` to today, and only the CLI knows it.
    alias_refs = True
    # No [backends.claude] settings: its __init__ takes no count, price or timeout.
    SETTINGS: Mapping[str, tuple[str, type]] = {}

    def __init__(
        self,
        *,
        executable: str | Path | None = None,
        which: WhichFn | None = None,
        runner: Runner | None = None,
        popen: PopenFactory | None = None,
        killer: Callable[[Any], None] | None = None,
    ) -> None:
        self._executable = Path(executable) if executable is not None else None
        self._which = which or shutil.which
        self._runner = runner or subprocess.run
        # The opener and the killer of a run whose only purpose is one stream line (resolving an alias); injectable, so
        # a test never starts `claude`.
        self._popen = popen or subprocess.Popen
        self._killer = killer or osplatform.kill_tree
        # What `claude --help` listed for `--permission-mode`, read once (ADR 0019 §3.1).
        self._permission_modes: tuple[str, ...] | None = None

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(
            # A read-only run is the file tools that only read (ADR 0023 §2): a probe or a gate call can use it.
            read_only_mode=True,
            native_schema_output=False,
            read_only_search=True,
            attestation=AttestationLevel.CLI_STREAM,
            reports_cost=True,
            # A write run gets the file tools only, confined to the request's cwd (ADR 0012 §2).
            write_mode=WriteMode.FILE_TOOLS,
        )

    def advisor_support(self) -> AdvisorSupport | None:
        """Claude Code can be the advisor: an MCP configuration per launch, and a system-prompt file (ADR 0013 §2).

        Its one-shot output is ``stream-json``, so the GUI's panel reads the answer while it is written (ADR 0018 §4):
        every launch gets a fresh reader, because the reader remembers whether the stream carried partial deltas.

        It offers every permission mode of ADR 0019 §3.1, as far as the installed CLI lists them: the probe runs when
        a caller asks which modes are offered, never here.
        """
        return AdvisorSupport(
            mcp_attach=McpAttach.FLAG,
            instructions=InstructionsMode.SYSTEM_PROMPT_FLAG,
            interactive_command=advisor_interactive_command,
            one_shot_command=advisor_one_shot_command,
            parse_one_shot=parse_advisor_one_shot,
            stream_line=ClaudeStreamReader(),
            # Every turn's stream carries the pool's windows: the advisor stores them and asks nothing extra.
            stream_quota=stream_quota,
            permission_mode_values=ADVISOR_PERMISSION_MODE_VALUES,
            permission_modes=self.permission_modes,
            acting_command=advisor_acting_command,
            acting_env=ADVISOR_ACTING_ENV,
        )

    def permission_modes(self) -> tuple[str, ...]:
        """What this machine's ``claude`` lists for ``--permission-mode``, read once per backend instance.

        The probe is ``claude --help`` through the backend's own runner, so a test injects its runner and never starts
        a CLI. A CLI that is not installed answers nothing, and the panel then offers Read alone.
        """
        if self._permission_modes is None:
            self._permission_modes = claude_permission_modes(
                self._resolve_executable(), runner=self._runner
            )
        return self._permission_modes

    def advisor_executable(self) -> Path | None:
        return self._resolve_executable()

    def discover(self) -> Discovery:
        try:
            executable = self._resolve_executable()
        except Exception as exc:  # noqa: BLE001 - discovery reports failures, it never raises
            return Discovery(backend=self.name, installed=False,
                             notes=(ADVISOR_NOTE, f"executable discovery failed: {type(exc).__name__}"))
        if executable is None:
            return Discovery(backend=self.name, installed=False,
                             notes=(ADVISOR_NOTE, "claude executable not found in PATH"))
        notes = [ADVISOR_NOTE]
        version = self._read_version(executable, notes)
        # The login state and the plan come from `claude auth status`: JSON in under a second and no model call. The
        # answer's e-mail, organisation and ids are never read out of it (see `parse_auth_status`).
        logged_in, plan = self._read_auth_status(executable)
        return Discovery(backend=self.name, installed=True, executable=executable, version=version,
                         logged_in=logged_in, plan=plan, notes=tuple(notes))

    def list_models(self) -> list[ModelInfo]:
        """The aliases ``--model`` accepts: the CLI has no model list command (ADR 0012 §7).

        The family is ``claude`` and the line is the alias, because the alias is what the routing table and the
        dispatcher compare; the exact model id is attested from the stream and never guessed here.
        """
        return [
            ModelInfo(ref=f"{NAME}:{alias}", provider_model_id=alias, family=FAMILY, line=alias)
            for alias in MODEL_ALIASES
        ]

    def read_quota(self) -> list[QuotaReading]:
        # No reader: the CLI reports no quota, so the dashboard says so instead of "no percentage" (ADR 0016 §2).
        return [QuotaReading.no_reader(QUOTA_POOL, source=QUOTA_SOURCE)]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        try:
            return self._dispatch_impl(request)
        except Exception as exc:  # noqa: BLE001 - a backend reports failures, it never raises
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message=f"claude dispatch failed: {type(exc).__name__}: {exc}",
            )

    def _dispatch_impl(self, request: DispatchRequest) -> DispatchResult:
        raw_ref = (request.model_ref or "").strip()
        prefix, sep, alias = raw_ref.partition(":")
        if sep != ":" or prefix != self.name:
            return DispatchResult(
                status=DispatchStatus.POLICY_DENIED,
                requested_model=request.model_ref,
                error_message=f"Model reference '{request.model_ref}' is not a claude model (expected 'claude:<alias>').",
            )
        alias = alias.strip().lower()
        if alias not in MODEL_ALIASES:
            return DispatchResult(
                status=DispatchStatus.POLICY_DENIED,
                requested_model=request.model_ref,
                error_message=f"Unknown claude model alias '{alias}' (expected one of {list(MODEL_ALIASES)}).",
            )
        if not request.prompt or not request.prompt.strip():
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message="Prompt must be non-empty.",
            )

        executable = self._resolve_executable()
        if executable is None:
            return DispatchResult(
                status=DispatchStatus.UNAVAILABLE,
                requested_model=request.model_ref,
                error_message="claude executable not found in PATH",
            )

        time_limit = (
            max(1, int(request.timeout_seconds))
            if request.timeout_seconds is not None
            else DEFAULT_TIMEOUT_SECONDS
        )
        subprocess_timeout = time_limit + SUBPROCESS_TIMEOUT_GRACE_SECONDS
        cwd = Path(request.cwd).resolve()
        # The read-only run and the write run differ only in their command line: which tools exist and what may be
        # done without a prompt (ADR 0023 §2). The stream, the attestation and the schema parsing are the same.
        build = read_only_command if request.read_only else write_command
        command = build(executable, prompt=request.prompt, alias=alias, cwd=cwd)

        started = time.monotonic()
        try:
            proc = self._runner(
                command,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=subprocess_timeout,
                shell=False,
                stdin=subprocess.DEVNULL,
                **osplatform.no_window_kwargs(),
            )
        except FileNotFoundError:
            return DispatchResult(
                status=DispatchStatus.UNAVAILABLE,
                requested_model=request.model_ref,
                duration_seconds=time.monotonic() - started,
                error_message=f"claude executable not found: {executable}",
            )
        except subprocess.TimeoutExpired as exc:
            return DispatchResult(
                status=DispatchStatus.TIMEOUT,
                requested_model=request.model_ref,
                duration_seconds=time.monotonic() - started,
                error_message=f"claude subprocess timed out after {subprocess_timeout}s",
                stderr_tail=_scrub_stderr_tail(_decode(exc.stderr)),
            )
        except Exception as exc:  # noqa: BLE001 - a failed subprocess is a failed dispatch
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                duration_seconds=time.monotonic() - started,
                error_message=f"claude subprocess failed: {type(exc).__name__}: {exc}",
            )
        return self._build_result(
            request=request,
            alias=alias,
            proc=proc,
            duration_seconds=time.monotonic() - started,
        )

    def _build_result(
        self,
        *,
        request: DispatchRequest,
        alias: str,
        proc: "subprocess.CompletedProcess[str]",
        duration_seconds: float,
    ) -> DispatchResult:
        """One run's stream as a ``DispatchResult``: the init model attests it, the result event carries the answer."""
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        stderr_tail = _scrub_stderr_tail(stderr)
        events = parse_stream(stdout)

        init_model = ""
        session_id: str | None = None
        result_event: dict[str, Any] | None = None
        for event in events:
            kind = str(event.get("type") or "").strip().lower()
            if kind == "system" and str(event.get("subtype") or "").strip().lower() == "init":
                init_model = str(event.get("model") or "").strip()
                session_id = str(event.get("session_id") or "").strip() or session_id
            elif kind == "result":
                result_event = event
                session_id = str(event.get("session_id") or "").strip() or session_id

        usage = result_event.get("usage") if result_event is not None else None
        usage = usage if isinstance(usage, Mapping) else {}
        input_tokens = _as_int(usage.get("input_tokens"))
        output_tokens = _as_int(usage.get("output_tokens"))
        thinking_tokens = _as_int(usage.get("thinking_tokens") or usage.get("reasoning_tokens"))
        cost_usd = _as_optional_float(result_event.get("total_cost_usd")) if result_event is not None else None
        text = str(result_event.get("result") or "") if result_event is not None else ""
        is_error = bool(result_event.get("is_error")) if result_event is not None else False
        subtype = str(result_event.get("subtype") or "").strip().lower() if result_event is not None else ""

        # The CLI has no native schema output: a schema request is answered in the result text, so the object is
        # parsed from it and the dispatcher validates it (ADR 0011 §7).
        structured_output: Any = None
        if request.json_schema is not None and text:
            from agi_maestro.model_probes import extract_json_object

            structured_output = extract_json_object(text)

        observed_alias = alias_of_model_id(init_model)
        substituted = bool(observed_alias) and observed_alias != alias
        attested = observed_alias == alias and bool(observed_alias)
        attestation = AttestationLevel.CLI_STREAM if attested else AttestationLevel.REQUESTED_ONLY
        observed_line = observed_alias if attested else ""
        details: dict[str, Any] = {
            "alias": alias,
            "init_model": init_model,
            "result_subtype": subtype,
            "events": len(events),
            # Which mode ran, so the recorded attempt says what the run could have done (ADR 0023 §2).
            "read_only": bool(request.read_only),
        }

        def result(status: DispatchStatus, message: str) -> DispatchResult:
            return DispatchResult(
                status=status,
                requested_model=request.model_ref,
                observed_model=init_model or None,
                observed_family=FAMILY if attested else UNKNOWN_FAMILY,
                observed_line=observed_line,
                attestation=attestation,
                text=text,
                structured_output=structured_output,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                cost_usd=cost_usd,
                duration_seconds=duration_seconds,
                session_id=session_id,
                exit_code=proc.returncode,
                error_message=redact_text(message),
                stderr_tail=stderr_tail,
                details=details,
                # The run's own rate_limit_event: the recorder stores it as a quota sample, for zero tokens.
                quota_readings=tuple(quota_windows(events)),
            )

        if substituted:
            return result(
                DispatchStatus.MODEL_SUBSTITUTED,
                f"claude substituted model: asked for '{alias}', the stream reports '{init_model}'",
            )
        # The CLI prints its auth and usage-limit messages on stdout or stderr, sometimes with no result event and
        # sometimes in a result event that is not flagged ``is_error``: the raw tail is what classifies those. A
        # flagged error carries its message in ``text``, which is what the CLI means by it.
        raw_tail = "\n".join(part for part in (stdout[-STDERR_TAIL_CHARS:], stderr[-STDERR_TAIL_CHARS:]) if part)
        error_text = " ".join(part for part in (text if is_error else "", stderr) if part)
        if result_event is None:
            message = (
                f"claude exited with {proc.returncode} and printed no result event"
                if proc.returncode != 0
                else "claude printed no result event"
            )
            return result(classify_error(raw_tail) or DispatchStatus.FAILED, message)
        if is_error:
            return result(
                classify_error(error_text) or DispatchStatus.FAILED,
                text or f"claude reported '{subtype or 'error'}'",
            )
        if subtype and subtype != "success":
            return result(
                classify_error(raw_tail) or DispatchStatus.FAILED,
                text or f"claude reported '{subtype}'",
            )
        if proc.returncode != 0:
            return result(
                classify_error(raw_tail) or DispatchStatus.FAILED,
                f"claude exited with {proc.returncode}",
            )
        return result(DispatchStatus.OK, "")

    def _resolve_executable(self) -> Path | None:
        if self._executable is not None:
            return self._executable
        found = self._which(NAME)
        return Path(found) if found else None

    def _read_auth_status(self, executable: Path) -> tuple[bool | None, str | None]:
        """``claude auth status`` as ``(logged_in, plan)``: a CLI that cannot answer it answers "unknown", silently.

        The same runner and no-window arguments as ``--version``. An exit code that is not 0 (a CLI too old to know
        the command), an output that is not the JSON above, or a timeout is not an error of this machine: it is the
        CLI giving no way to tell, so no note is added and discovery reports ``None`` for both.
        """
        try:
            proc = self._runner(
                [str(executable), "auth", "status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=AUTH_STATUS_TIMEOUT_SECONDS,
                shell=False,
                stdin=subprocess.DEVNULL,
                **osplatform.no_window_kwargs(),
            )
        except Exception:  # noqa: BLE001 - a probe that cannot run knows nothing, and says nothing
            return None, None
        if proc.returncode != 0:
            return None, None
        return parse_auth_status(_decode(getattr(proc, "stdout", "")))

    def resolve_model_ids(self, refs: Sequence[str], *, timeout_seconds: float = 20.0) -> dict[str, str]:
        """The exact model ids behind the alias refs, each read from one killed-at-once CLI run (zero tokens).

        The CLI prints the id it resolved an alias to in the first line of its stream, before any request, so one run
        per alias — asked one after another, never in parallel — is enough and costs nothing. An alias whose id
        cannot be read, or an id that does not belong to the alias it was asked for, is left out rather than guessed.
        """
        executable = self._resolve_executable()
        if executable is None:
            return {}
        resolved: dict[str, str] = {}
        for ref in refs or ():
            alias = _alias_of_ref(str(ref), self.name)
            if alias not in MODEL_ALIASES:
                continue
            model_id = self._read_model_id(executable, alias, timeout_seconds)
            if model_id and alias_of_model_id(model_id) == alias:
                resolved[str(ref)] = model_id
        return resolved

    def _read_model_id(self, executable: Path, alias: str, timeout_seconds: float) -> str:
        """One alias's id, or ``""``: the process is killed and reaped whatever the run printed."""
        try:
            proc = self._popen(
                model_id_command(executable, alias),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                **osplatform.own_session_kwargs(),
                **osplatform.no_window_kwargs(),
            )
        except Exception:  # noqa: BLE001 - a CLI that cannot start answers no id
            return ""
        try:
            return _first_init_model(proc, timeout_seconds)
        finally:
            self._killer(proc)
            try:
                proc.wait(timeout=MODEL_ID_TIMEOUT_SECONDS)
            except Exception:  # noqa: BLE001 - a process that will not be reaped is abandoned, not waited for
                pass
            _close_streams(proc)

    def _read_version(self, executable: Path, notes: list[str]) -> str | None:
        try:
            proc = self._runner(
                [str(executable), "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=VERSION_TIMEOUT_SECONDS,
                shell=False,
                stdin=subprocess.DEVNULL,
                **osplatform.no_window_kwargs(),
            )
        except Exception as exc:  # noqa: BLE001 - a version probe never fails discovery
            notes.append(f"`claude --version` failed: {type(exc).__name__}")
            return None
        if proc.returncode != 0:
            notes.append(f"`claude --version` exited with {proc.returncode}")
            return None
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if not lines:
            notes.append("`claude --version` printed nothing")
            return None
        return lines[0][:120]


def _decode(value: Any) -> str:
    """A subprocess's captured stderr as text (``TimeoutExpired`` may carry bytes)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _alias_of_ref(ref: str, backend: str) -> str:
    """The alias of one ref of this backend (``claude:opus`` -> ``opus``); a ref of another backend names none."""
    prefix, sep, slug = str(ref or "").strip().partition(":")
    if not sep:
        return str(ref or "").strip().lower()
    return slug.strip().lower() if prefix.strip().lower() == backend else ""


def _first_init_model(proc: Any, timeout_seconds: float) -> str:
    """The model id of the first init line a process prints, or ``""`` when it prints none within the deadline.

    A reader thread takes the lines, so the deadline binds even when the CLI prints nothing at all: the caller kills
    the process either way, which is what ends a thread still waiting for a line.
    """
    found: list[str] = []
    done = threading.Event()

    def read() -> None:
        try:
            stream = getattr(proc, "stdout", None)
            if stream is None:
                return
            for line in stream:
                model = init_model_of_line(line)
                if model:
                    found.append(model)
                    return
        except Exception:  # noqa: BLE001 - a pipe the kill closed is the end of the read, not a failure
            return
        finally:
            done.set()

    threading.Thread(target=read, name="claude-model-id", daemon=True).start()
    done.wait(max(0.0, float(timeout_seconds)))
    return found[0] if found else ""


def _close_streams(proc: Any) -> None:
    """Close the pipes of a killed process, so a reader thread waiting on one is released."""
    for name in ("stdout", "stderr", "stdin"):
        stream = getattr(proc, name, None)
        close = getattr(stream, "close", None)
        if close is None:
            continue
        try:
            close()
        except Exception:  # noqa: BLE001 - closing a pipe a dead process held never fails a probe
            pass
