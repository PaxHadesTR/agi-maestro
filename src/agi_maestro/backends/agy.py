"""The ``agy`` backend: the Antigravity CLI behind the backend interface (ADR 0011 §1).

``agy_adapter`` stays the CLI driver; this module only adapts its results to ``backends.base``. Routing, budgets,
schema validation and dispatch records stay with the dispatcher. A write dispatch (``read_only=False``) runs agy in
``--mode accept-edits`` behind the tool gate this module installs in the request's ``cwd`` (ADR 0012 §2).

The CLI also keeps a record of this machine: one SQLite file per conversation, and its ``gen_metadata`` rows carry the
model and the tokens of each generation. ``local_usage`` counts a pool's use of its current window from them —
read-only, newest first, bounded — so a quota window can be followed without asking the provider anything. And since a
``/usage`` read only succeeds for an account agy is signed in to, ``discover`` takes the login state from that read.
The plan is a second question, asked of agy's own protocol server (``agy_account``).
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

from agi_maestro import agy_account, model_catalog, model_quota, osplatform, paths
from agi_maestro.agy_adapter import AgyDispatchResult, AntigravityCliAdapter
from agi_maestro.agy_hooks import GateError, has_workspace_config, installed_gate
from agi_maestro.backends.base import (
    AttestationLevel,
    AdvisorSupport,
    AdvisorTurnResult,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    InstructionsMode,
    LocalUsage,
    McpAttach,
    McpAttachData,
    ModelInfo,
    QuotaReading,
    UNKNOWN_FAMILY,
    WriteMode,
    canonical_line,
    compose_initial_prompt,
    plain_text_turn,
)
from agi_maestro.model_attestation import (
    AttestationResult,
    AttestationStatus,
    GenerationUsage,
    attest_conversation_model,
    parse_gen_metadata_blob,
    parse_conversation_start,
    parse_generation_usage,
)
from agi_maestro.model_registry import ModelRefError, model_effort, model_family, model_line, split_model_ref
from agi_maestro.redaction import redact_text

QUOTA_SOURCE = model_quota.USAGE_SOURCE
STDERR_TAIL_CHARS = 2000
VERSION_TIMEOUT_SECONDS = 10
# The folders agy and the Antigravity app keep one SQLite file per conversation in, under the Gemini home. Their
# `gen_metadata` table is the same protobuf attestation reads, token counts included, so what a pool already used on
# this machine is readable without asking the provider anything.
CONVERSATION_DIRS: tuple[str, ...] = ("antigravity-cli/conversations", "antigravity/conversations")
# The bound of one scan of those files: newest first, at most this many files and this many seconds. A machine with a
# long history must never block a quota check on it, so the scan answers what it counted and says it was not complete.
LOCAL_USAGE_MAX_FILES = 3000
LOCAL_USAGE_MAX_SECONDS = 20.0
# How long one conversation file may take to open: a file another process is writing is skipped, not waited for.
LOCAL_USAGE_FILE_TIMEOUT_SECONDS = 2.0
# The CLI's own wording when it refuses to open a conversation under parallel load: a transient refusal, not an
# answer, so it maps to UNAVAILABLE and the dispatcher falls back (ADR 0011 §2).
EMPTY_CONVERSATION_ID_MARKER = "empty conversation id"
# The CLI's own wording when the provider no longer offers the requested model (verified 2026-11-28): the answer maps
# to MODEL_UNAVAILABLE, so the dispatcher falls back and the routing table follows (ADR 0011 §2).
UNKNOWN_MODEL_MARKER = "is not recognized as a known model"

# agy lists a directory only through `run_command`, which the gate denies, so a write dispatch says where the files
# are instead: the repair loop puts the manifest in the prompt (ADR 0012 §2).
WRITE_PROMPT_NOTE = "List of files is in the prompt; use read_file with exact relative paths."

# What a read-only run is told when it starts outside the repository (`AgyBackend._dispatch_read`).
READ_OUTSIDE_NOTE = (
    "The repository is the folder {root}. Your working directory is an empty folder, not the repository: use absolute "
    "paths below {root} for every tool call. In your answer, name files by their path relative to the repository."
)

WEB_TOOLS = frozenset({"search_web", "read_url_content", "read_browser_page", "open_browser_url"})


def _empty_workspace() -> Path:
    """An empty folder of the program's own: nothing in it can configure agy.

    It is one fixed folder, because agy remembers every folder it ever worked in as a project of the user's. When
    something was put into it, a fresh temporary one is used instead.
    """
    folder = paths.cache_dir(paths.app_home()) / "empty-workspace"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if not any(folder.iterdir()):
            return folder
    except OSError:
        pass
    return Path(tempfile.mkdtemp(prefix="agi-maestro-empty-"))


def _count_web_tool_calls(events: list[dict[str, Any]] | None) -> int:
    count = 0
    for event in events or []:
        step = event.get("step_update") if isinstance(event, dict) else None
        if isinstance(step, dict) and step.get("tool_name") in WEB_TOOLS and step.get("state") == "DONE":
            count += 1
    return count


# The `/usage` group each model family draws from. A family missing here has an unknown pool.
QUOTA_POOLS: Mapping[str, str] = MappingProxyType({
    "gemini": model_quota.GROUP_GEMINI,
    "claude": "Claude and GPT models",
    "gpt": "Claude and GPT models",
})

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
# The quota reader seam: the windows the parser kept (``model_quota.read_quota_windows``), or the phase 1 shape of
# percentages per group, which a test or an older caller may still inject.
QuotaReader = Callable[[], "Any"]

# Every status / error_code ``AntigravityCliAdapter.dispatch`` can return, with the agy_adapter.py line numbers of
# the literals:
#
#   SUCCESS                   / None                                      (897 / -)     -> OK
#   PROVIDER_QUOTA_EXHAUSTED  / PROVIDER_QUOTA_EXHAUSTED                  (822 / 836)   -> QUOTA_EXHAUSTED
#   CLI_AUTHENTICATION_FAILED / AUTHENTICATION_FAILED                     (796 / 810)   -> AUTH_REQUIRED
#   CLI_UNAVAILABLE           / CLI_UNAVAILABLE                           (659 / 673)   -> UNAVAILABLE
#   CLI_TIMEOUT               / TIMEOUT                                   (723 / 737)   -> TIMEOUT
#   INVALID_MODEL             / INVALID_PROMPT_OR_MODEL                   (680 / 694)   -> POLICY_DENIED
#   REPAIR_WORKER_DISABLED    / REPAIR_WORKER_WRITABLE_DISPATCH_DISABLED  (no longer produced) -> POLICY_DENIED
#   CLI_CANCELLED             / CANCELLED                                 (746 / 760)   -> FAILED
#   CLI_EXECUTION_FAILED      / SUBPROCESS_ERROR                          (768 / 782)   -> FAILED
#   CLI_EXECUTION_FAILED      / NONZERO_EXIT                              (851 / 865)   -> FAILED
#   CLI_EXECUTION_FAILED      / INCOMPLETE_STREAM                         (875 / 889)   -> FAILED
#
# The AgyDispatchResult status field (line 258) also declares FAILED and PERMISSION_TEST_FAILED, which map to FAILED
# and POLICY_DENIED (a read-only permission test that failed is a safety refusal), but dispatch() produces neither
# today. ``dispatch_uncertain`` (line 286) names DISPATCH_UNCERTAIN, which no adapter code path produces; any status
# outside this table falls back to the error_code table, then to FAILED.
# A non-OK answer whose message says "empty conversation id" is UNAVAILABLE whatever its status (see
# ``_dispatch_status``): the CLI refused to open a conversation, so the dispatcher falls back.
AGY_STATUS_MAP: Mapping[str, DispatchStatus] = MappingProxyType({
    "SUCCESS": DispatchStatus.OK,
    "PROVIDER_QUOTA_EXHAUSTED": DispatchStatus.QUOTA_EXHAUSTED,
    "CLI_AUTHENTICATION_FAILED": DispatchStatus.AUTH_REQUIRED,
    "CLI_UNAVAILABLE": DispatchStatus.UNAVAILABLE,
    "CLI_TIMEOUT": DispatchStatus.TIMEOUT,
    "INVALID_MODEL": DispatchStatus.POLICY_DENIED,
    "REPAIR_WORKER_DISABLED": DispatchStatus.POLICY_DENIED,
    "PERMISSION_TEST_FAILED": DispatchStatus.POLICY_DENIED,
    "CLI_CANCELLED": DispatchStatus.FAILED,
    "CLI_EXECUTION_FAILED": DispatchStatus.FAILED,
    "FAILED": DispatchStatus.FAILED,
})

# error_code -> DispatchStatus, consulted when a status is not in the table above: an adapter change must never turn
# a known failure into a silent OK.
AGY_ERROR_CODE_MAP: Mapping[str, DispatchStatus] = MappingProxyType({
    "REPAIR_WORKER_WRITABLE_DISPATCH_DISABLED": DispatchStatus.POLICY_DENIED,
    "INVALID_PROMPT_OR_MODEL": DispatchStatus.POLICY_DENIED,
    "CLI_UNAVAILABLE": DispatchStatus.UNAVAILABLE,
    "TIMEOUT": DispatchStatus.TIMEOUT,
    "AUTHENTICATION_FAILED": DispatchStatus.AUTH_REQUIRED,
    "PROVIDER_QUOTA_EXHAUSTED": DispatchStatus.QUOTA_EXHAUSTED,
    "CANCELLED": DispatchStatus.FAILED,
    "SUBPROCESS_ERROR": DispatchStatus.FAILED,
    "NONZERO_EXIT": DispatchStatus.FAILED,
    "INCOMPLETE_STREAM": DispatchStatus.FAILED,
})


def _dispatch_status(agy: AgyDispatchResult) -> DispatchStatus:
    mapped = AGY_STATUS_MAP.get(agy.status)
    if mapped is None:
        mapped = AGY_ERROR_CODE_MAP.get(agy.error_code or "", DispatchStatus.FAILED)
    if mapped is DispatchStatus.OK:
        return mapped
    combined = f"{agy.error_message or ''} {agy.stderr or ''}".lower()
    if EMPTY_CONVERSATION_ID_MARKER in combined:
        # The CLI refused to open a conversation under parallel load. That is not the model's answer: it is
        # transient, so the dispatcher falls back to the next candidate (ADR 0011 §2).
        return DispatchStatus.UNAVAILABLE
    if UNKNOWN_MODEL_MARKER in combined:
        # The provider no longer offers the requested model. That is not a policy refusal of this run: the
        # dispatcher falls back and the routing table follows the withdrawal (ADR 0011 §2).
        return DispatchStatus.MODEL_UNAVAILABLE
    return mapped


def _as_utc(moment: Any) -> datetime | None:
    """A moment as aware UTC, or ``None`` when it is not one; a naive moment is read as UTC."""
    if not isinstance(moment, datetime):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _generation_family(backend_model_id: str | None, display_name: str | None) -> str:
    """The family of one generation, from the names agy's record carries; ``""`` when it cannot be told."""
    for name in (backend_model_id, display_name):
        if not name:
            continue
        try:
            family = model_family(name)
        except ModelRefError:  # a display name that is no model reference names no family
            continue
        if family != UNKNOWN_FAMILY:
            return family
    return ""


def _generations_of(path: Path) -> tuple[datetime | None, list[tuple[str, GenerationUsage]]]:
    """When one conversation began, and its generations as ``(family, usage)``, read-only, skipping the unreadable.

    A file another process is writing, one a lock refuses or one that is not a conversation database answers nothing:
    a scan of a directory of records reports what it could read and never fails on one of them.
    """
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=LOCAL_USAGE_FILE_TIMEOUT_SECONDS)) as conn:
            rows = conn.execute("SELECT data FROM gen_metadata").fetchall()
            try:
                first = conn.execute("SELECT data FROM trajectory_metadata_blob LIMIT 1").fetchone()
            except sqlite3.Error:  # an older file without the table: its start is unknown
                first = None
    except (sqlite3.Error, OSError):
        return None, []
    began = parse_conversation_start(first[0]) if first else None
    found: list[tuple[str, GenerationUsage]] = []
    for row in rows:
        blob = row[0]
        try:
            record = parse_gen_metadata_blob(blob)
        except Exception:  # noqa: BLE001 - a row this parser cannot read is not a generation it may count
            continue
        family = _generation_family(record.backend_model_id, record.display_model_name)
        if not family:
            continue
        usage = parse_generation_usage(blob)
        if usage is None:
            continue
        found.append((family, usage))
    return began, found


def _family_and_line(observed_model: str | None) -> tuple[str, str]:
    """Family and line of the model agy reported; unknown when it cannot be parsed, so independence fails closed."""
    if not observed_model:
        return UNKNOWN_FAMILY, ""
    try:
        family = model_family(observed_model)
    except ModelRefError:
        return UNKNOWN_FAMILY, ""
    return family, canonical_line(observed_model)


# --- the advisor (ADR 0013 §2-§3) -----------------------------------------------------------------------------------


def advisor_registration_command(executable: str | Path, name: str, mcp: McpAttachData) -> list[str]:
    """``agy mcp add --env KEY=VALUE ... <name> -- <py> -m agi_maestro mcp-serve`` (ADR 0013 §2).

    The flags must come BEFORE the name, and ``--`` ends them: agy keeps its MCP servers in its own configuration, so
    the advisor is attached by registering the program's server once.
    """
    command = [str(executable), "mcp", "add"]
    for key, value in mcp.env.items():
        command += ["--env", f"{key}={value}"]
    command += [name, "--", mcp.command, *mcp.args]
    return command


# The backend method delegates here; the alias keeps the method body from reading as a recursive call.
_registration_argv = advisor_registration_command


def advisor_interactive_command(
    *,
    executable: str | Path,
    model: str | None,
    instructions_text: str,
    instructions_file: Path | None,
    mcp: McpAttachData,
    cwd: Path,
) -> list[str]:
    """``agy -i <initial prompt> --model <slug>``: the instructions are the first message (ADR 0013 §3).

    The model is passed the way ``agy_adapter.build_command`` passes it today: ``--model <slug>`` after the prompt.
    """
    command = [str(executable), "-i", compose_initial_prompt(instructions_text, "")]
    if model:
        command += ["--model", model]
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
    """``agy -p <prompt> --model <slug>``, the prompt starting with the instructions (ADR 0013 §3)."""
    command = [str(executable), "-p", compose_initial_prompt(instructions_text, prompt)]
    if model:
        command += ["--model", model]
    return command


def parse_advisor_one_shot(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
    """One ``ask`` run as a turn: ``agy -p`` prints its answer as plain text."""
    return plain_text_turn(stdout, stderr, returncode, cli="agy")


class AgyBackend(Backend):
    """The Antigravity CLI as a backend. Wraps ``AntigravityCliAdapter``; every dependency is injectable so tests
    never start agy."""

    name = "agy"
    # No [backends.agy] settings: its __init__ takes no count, price or timeout.
    SETTINGS: Mapping[str, tuple[str, type]] = {}

    def __init__(
        self,
        *,
        adapter: AntigravityCliAdapter | None = None,
        conversations_dir: Path | None = None,
        known_model_lines: frozenset[str] | None = None,
        quota_reader: QuotaReader | None = None,
        models_runner: Runner | None = None,
        version_runner: Runner | None = None,
        plan_reader: Callable[..., str | None] | None = None,
    ) -> None:
        self._adapter = adapter or AntigravityCliAdapter()
        self._conversations_dir = conversations_dir
        self._known_model_lines = known_model_lines
        self._quota_reader = quota_reader or model_quota.read_quota_windows
        self._models_runner = models_runner
        self._version_runner = version_runner or subprocess.run
        self._plan_reader = plan_reader or agy_account.read_plan
        # The readings `discover` made: the login state comes from them, and the `read_quota` that follows a discovery
        # answers them instead of asking `agy -p /usage` a second time for the same snapshot.
        self._discovery_readings: list[QuotaReading] | None = None

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(
            read_only_mode=True,
            native_schema_output=True,
            read_only_search=True,
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            session_resume=True,
            web_access=True,
            reports_cost=False,
            reports_web_tool_calls=True,
            write_mode=WriteMode.FILE_TOOLS,
        )

    def advisor_support(self) -> AdvisorSupport | None:
        """agy can be the advisor: the server is registered in its own configuration, and the instructions open the
        prompt (ADR 0013 §2)."""
        return AdvisorSupport(
            mcp_attach=McpAttach.REGISTRATION,
            instructions=InstructionsMode.INITIAL_PROMPT,
            interactive_command=advisor_interactive_command,
            one_shot_command=advisor_one_shot_command,
            parse_one_shot=parse_advisor_one_shot,
            loads_repository_config=has_workspace_config,
        )

    def advisor_executable(self) -> Path | None:
        """agy lives in LOCALAPPDATA or PATH, so its own discovery decides, not ``shutil.which``."""
        try:
            return self._adapter.discover_executable()
        except Exception:  # noqa: BLE001 - an unresolvable executable is "not on this machine"
            return None

    def advisor_registration_command(self, executable: str | Path, name: str,
                                     mcp: McpAttachData) -> list[str] | None:
        """The ``agy mcp add`` argv of this CLI's registration (ADR 0013 §2)."""
        return _registration_argv(executable, name, mcp)

    def discover(self) -> Discovery:
        notes: list[str] = []
        try:
            executable = self._adapter.discover_executable()
        except Exception as exc:  # noqa: BLE001 - discovery reports failures, it never raises
            return Discovery(backend=self.name, installed=False,
                             notes=(f"executable discovery failed: {type(exc).__name__}",))
        if executable is None:
            return Discovery(backend=self.name, installed=False, notes=("agy executable not found",))
        version = self._read_version(executable, notes)
        # agy has no login command, but a `/usage` read only succeeds for an account it is signed in to: the readings
        # of that one read are kept for the `read_quota` discovery makes next, so the state costs no extra call.
        readings = self._read_quota_readings()
        self._discovery_readings = readings
        logged_in = True if any(reading.percent_left is not None for reading in readings) else None
        # An account that is not known to be signed in has no plan to ask for, and the question would only cost time.
        plan = self._plan_reader(executable) if logged_in else None
        return Discovery(backend=self.name, installed=True, executable=executable, version=version,
                         logged_in=logged_in, plan=plan, notes=tuple(notes))

    def read_version(self) -> str | None:
        """The version alone: what the Engine's frequent version check asks for, without a quota read."""
        try:
            executable = self._adapter.discover_executable()
        except Exception:  # noqa: BLE001 - an unresolvable executable has no version
            return None
        if executable is None:
            return None
        return self._read_version(executable, [])

    def list_models(self) -> list[ModelInfo]:
        try:
            executable = self._adapter.discover_executable()
            if executable is None:
                return []
            listing = model_catalog.run_agy_models(executable=executable, runner=self._models_runner)
            return [
                ModelInfo(
                    ref=f"{self.name}:{entry.slug}",
                    provider_model_id=entry.slug,
                    family=model_family(entry.slug),
                    line=model_line(entry.slug),
                    effort=model_effort(entry.slug),
                    quota_pool=QUOTA_POOLS.get(model_family(entry.slug)),
                )
                for entry in model_catalog.parse_agy_models_listing(listing)
            ]
        except Exception:  # noqa: BLE001 - a listing failure is an empty catalogue, never an exception
            return []

    def read_quota(self) -> list[QuotaReading]:
        if self._discovery_readings is not None:
            # `discover` read the quota a moment ago (its login state comes from that read): the snapshot asks once.
            readings, self._discovery_readings = self._discovery_readings, None
            return readings
        return self._read_quota_readings()

    def _read_quota_readings(self) -> list[QuotaReading]:
        """Every window ``agy -p /usage`` reports, or the one ``unknown`` reading when it cannot be read."""
        try:
            groups = self._quota_reader()
        except Exception:  # noqa: BLE001 - an unreadable quota is unknown, never an exception
            groups = None
        if not groups:
            return [QuotaReading.unknown(model_quota.GROUP_GEMINI, source=QUOTA_SOURCE)]
        if isinstance(groups, Mapping):
            # A reader that answers percentages only (the phase 1 seam): one reading per group, no window.
            return [
                QuotaReading(pool=pool, percent_left=percent, source=QUOTA_SOURCE)
                for pool, percent in sorted(groups.items())
            ]
        # The windows the parser kept: one reading per (pool, window), with the reset time the CLI printed.
        return [
            QuotaReading(
                pool=window.pool,
                percent_left=window.percent_left,
                resets_at=window.resets_at,
                source=QUOTA_SOURCE,
                window=window.window,
            )
            for window in sorted(groups, key=lambda item: (item.pool, item.window or ""))
        ]

    def local_usage(self, since: Mapping[str, datetime]) -> list[LocalUsage]:
        """What each pool already used on this machine, read from agy's own conversation records.

        Every conversation is one SQLite file whose ``gen_metadata`` rows carry the model and the tokens of one
        generation, so a pool's use of its current window is countable here, without asking the provider and without a
        model call. A conversation counts for a pool when it began after that pool's window did and it holds
        generations of the pool's families: its generations are the calls, their input and output tokens the tokens, and
        the file is one session. A generation carries no time of its own, so an older conversation that goes on in this
        window is left out: counting last week's tokens would make the pool look larger than it is. Files are read
        newest first, read-only, and a locked or broken one is skipped; the scan ends at the first file that is older
        than every window, or after the file or time budget, which it says with ``complete=False``.
        """
        windows: dict[str, datetime] = {}
        for pool, moment in (since or {}).items():
            moment_utc = _as_utc(moment)
            if moment_utc is not None:
                windows[str(pool)] = moment_utc
        if not windows:
            return []
        counted: dict[str, dict[str, Any]] = {
            pool: {"tokens": 0, "calls": 0, "sessions": 0, "newest": None} for pool in windows
        }
        complete = True
        deadline = time.monotonic() + LOCAL_USAGE_MAX_SECONDS
        seen = 0
        for path, changed_at in self._conversation_files():
            pools = [pool for pool, moment in windows.items() if changed_at > moment]
            if not pools:
                break  # the files come newest first: every other one is older still
            if seen >= LOCAL_USAGE_MAX_FILES or time.monotonic() >= deadline:
                complete = False
                break
            seen += 1
            began, generations = _generations_of(path)
            pools = [pool for pool in pools if began is None or began > windows[pool]]
            if not generations or not pools:
                continue
            touched: set[str] = set()
            for family, usage in generations:
                pool = QUOTA_POOLS.get(family)
                if pool not in pools:
                    continue
                bucket = counted[pool]
                bucket["tokens"] += usage.tokens
                bucket["calls"] += 1
                if bucket["newest"] is None or changed_at > bucket["newest"]:
                    bucket["newest"] = changed_at
                touched.add(pool)
            for pool in touched:
                counted[pool]["sessions"] += 1
        return [
            LocalUsage(
                pool=pool,
                tokens=int(bucket["tokens"]),
                calls=int(bucket["calls"]),
                sessions=int(bucket["sessions"]),
                newest_at=bucket["newest"],
                complete=complete,
            )
            for pool, bucket in counted.items()
            if bucket["calls"]
        ]

    def _conversation_files(self) -> list[tuple[Path, datetime]]:
        """Every conversation file of this machine with the moment it last changed, newest first."""
        found: list[tuple[Path, datetime]] = []
        for folder in self._conversation_dirs():
            try:
                candidates = list(folder.glob("*.db"))
            except OSError:  # a folder the OS refuses to list holds nothing this scan can read
                continue
            for path in candidates:
                try:
                    if not path.is_file():
                        continue
                    changed_at = _as_utc(datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc))
                except OSError:  # a file that vanished between the listing and the stat
                    continue
                if changed_at is not None:
                    found.append((path, changed_at))
        found.sort(key=lambda item: item[1], reverse=True)
        return found

    def _conversation_dirs(self) -> list[Path]:
        """The folders agy's own records and the Antigravity app's live in; the injected one replaces both."""
        if self._conversations_dir is not None:
            return [Path(self._conversations_dir)]
        try:
            home = paths.gemini_home()
        except Exception:  # noqa: BLE001 - no readable home means no record of this machine
            return []
        return [home / part for part in CONVERSATION_DIRS]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        try:
            return self._dispatch(request)
        except Exception as exc:  # noqa: BLE001 - a backend reports failures, it never raises
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message=f"{type(exc).__name__}: {exc}",
            )

    def _dispatch(self, request: DispatchRequest) -> DispatchResult:
        try:
            backend, slug = split_model_ref(request.model_ref)
        except ModelRefError as exc:
            return DispatchResult(status=DispatchStatus.POLICY_DENIED, requested_model=request.model_ref,
                                  error_message=str(exc))
        if backend != self.name:
            return DispatchResult(
                status=DispatchStatus.POLICY_DENIED,
                requested_model=request.model_ref,
                error_message=f"Model '{request.model_ref}' belongs to backend '{backend}', not '{self.name}'.",
            )
        if not request.read_only:
            return self._dispatch_write(request, slug)
        return self._dispatch_read(request, slug)

    def _dispatch_read(self, request: DispatchRequest, slug: str) -> DispatchResult:
        """A read-only dispatch: plan mode, in the repository itself unless the repository configures agy.

        agy starts the hooks and the MCP servers a repository names in ``.agents`` without asking in ``-p`` mode, so a
        repository that has such a folder is read from outside: the run starts in an empty folder and gets the
        repository's path (ADR 0026 §2). ``--add-dir`` is no way around it: agy loads the configuration of an added
        folder as well.
        """
        outside = has_workspace_config(request.cwd)
        repository = Path(request.cwd).resolve()
        prompt = request.prompt
        if outside and prompt and prompt.strip():
            prompt = f"{READ_OUTSIDE_NOTE.format(root=repository)}\n\n{prompt}"
        schema_path: Path | None = None
        try:
            if request.json_schema is not None:
                schema_path = self._write_schema(request.json_schema)
            agy = self._adapter.dispatch(
                prompt=prompt,
                model_id=slug,
                cwd=_empty_workspace() if outside else request.cwd,
                mode="plan",
                timeout_seconds=request.timeout_seconds,
                isolated=True,
                read_root=repository if outside else None,
                json_schema_path=schema_path,
                # Whether a model may run is decided before the backend is called: by the eligibility table and
                # the dispatcher (ADR 0011 §4-§5), or by measurement for a model that is not in a table yet. The
                # adapter applies only the hard policy and plan mode, and probe mode also attaches the isolated
                # session settings (no MCP tools, no shell commands).
                probe=True,
            )
        finally:
            if schema_path is not None:
                schema_path.unlink(missing_ok=True)
        return self._to_dispatch_result(agy, slug)

    def _dispatch_write(self, request: DispatchRequest, slug: str) -> DispatchResult:
        """A write dispatch: agy's file tools behind the gate, in accept-edits mode (ADR 0012 §2)."""
        if not request.prompt or not request.prompt.strip():
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=f"{self.name}:{slug}",
                error_message="Prompt must be non-empty.",
            )
        prompt = f"{request.prompt.rstrip()}\n\n{WRITE_PROMPT_NOTE}"
        schema_path: Path | None = None
        try:
            if request.json_schema is not None:
                schema_path = self._write_schema(request.json_schema)
            # The gate's log lies outside the workspace: it says which calls the gate judged, and agy runs a call
            # whose hook could not start (ADR 0026 §2).
            with tempfile.TemporaryDirectory(prefix="agi-maestro-gate-", ignore_cleanup_errors=True) as folder:
                with installed_gate(request.cwd, log_path=Path(folder) / "gate.jsonl") as gate:
                    agy = self._adapter.dispatch(
                        prompt=prompt,
                        model_id=slug,
                        cwd=request.cwd,
                        mode="accept-edits",
                        timeout_seconds=request.timeout_seconds,
                        isolated=True,
                        json_schema_path=schema_path,
                        allow_write=True,
                    )
                    gate.verify()
                    gate.verify_calls(agy.events)
        except GateError as exc:
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=f"{self.name}:{slug}",
                error_message=str(exc),
            )
        finally:
            if schema_path is not None:
                schema_path.unlink(missing_ok=True)
        return self._to_dispatch_result(agy, slug)

    def _to_dispatch_result(self, agy: AgyDispatchResult, slug: str) -> DispatchResult:
        from agi_maestro.structured_delivery import structured_output_from_events

        status = _dispatch_status(agy)
        attestation = AttestationLevel.REQUESTED_ONLY
        observed_model = agy.observed_model
        attestation_status: str | None = None
        if status is DispatchStatus.OK and agy.conversation_id:
            attest = self._attest(agy.conversation_id, slug)
            attestation_status = attest.status if attest is not None else None
            if attest is not None and attest.status == AttestationStatus.RUNTIME_ATTESTED:
                attestation = AttestationLevel.RUNTIME_ATTESTED
                observed_model = attest.observed_model or slug
            elif attest is not None and attest.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH:
                status = DispatchStatus.MODEL_SUBSTITUTED
                observed_model = attest.observed_model or agy.observed_model
        observed_family, observed_line = _family_and_line(observed_model)
        return DispatchResult(
            status=status,
            requested_model=f"{self.name}:{slug}",
            observed_model=observed_model,
            observed_family=observed_family,
            observed_line=observed_line,
            attestation=attestation,
            text=agy.response_text,
            structured_output=structured_output_from_events(agy.events),
            input_tokens=agy.input_tokens,
            output_tokens=agy.output_tokens,
            thinking_tokens=agy.thinking_tokens,
            duration_seconds=agy.execution_duration,
            retry_after_seconds=agy.retry_after_seconds,
            session_id=agy.conversation_id,
            exit_code=agy.returncode,
            error_message=agy.error_message or "",
            stderr_tail=redact_text((agy.stderr or "")[-STDERR_TAIL_CHARS:]),
            details={
                "agy_status": agy.status,
                "error_code": agy.error_code,
                "attestation_status": attestation_status,
                "web_tool_calls": _count_web_tool_calls(agy.events),
            },
        )

    def _attest(self, conversation_id: str, slug: str) -> AttestationResult | None:
        try:
            return attest_conversation_model(
                conversation_id,
                slug,
                conversations_dir=self._conversations_dir,
                # Before the first catalogue is read, the requested line is the one line that is known: agy names a
                # model "Gemini Hydrogen (Low)", and only a known line turns that back into `gemini-4-hydrogen-low`.
                known_model_lines=self._model_lines() or frozenset({model_line(slug)}),
            )
        except Exception:  # noqa: BLE001 - an attestation failure means "cannot attest", not a failed dispatch
            return None

    def _model_lines(self) -> frozenset[str] | None:
        """The catalogue's agy model lines, which make attestation stricter (a longer sibling line's internal id
        is rejected). Injected in tests; otherwise read from the configured database, None when it has none."""
        if self._known_model_lines is not None:
            return self._known_model_lines
        try:
            from agi_maestro import paths
            from agi_maestro.model_catalog import known_model_lines

            return known_model_lines(paths.database_path())
        except Exception:  # noqa: BLE001 - no catalogue: attestation still checks the exact model
            return None

    def _read_version(self, executable: Path, notes: list[str]) -> str | None:
        try:
            proc = self._version_runner(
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
            notes.append(f"`agy --version` failed: {type(exc).__name__}")
            return None
        if proc.returncode != 0:
            notes.append(f"`agy --version` exited with {proc.returncode}")
            return None
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if not lines:
            notes.append("`agy --version` printed nothing")
            return None
        return lines[0][:120]

    @staticmethod
    def _write_schema(schema: Mapping[str, Any]) -> Path:
        with tempfile.NamedTemporaryFile(
            "w", prefix="agy-schema-", suffix=".json", delete=False, encoding="utf-8",
        ) as handle:
            json.dump(dict(schema), handle, ensure_ascii=False)
            return Path(handle.name)
