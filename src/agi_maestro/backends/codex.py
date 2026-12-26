"""The OpenAI Codex CLI backend (ADR 0011).

``codex exec --json`` runs one prompt headless and records the model that actually ran in its session file, so this
backend can attest at ``CLI_STREAM``. It reports facts only: the plan, the models and the quota are what the CLI
reports, and eligibility (a free plan is a reserve) is decided by the dispatcher, never here.

Two rules shape the module:

- ``<codex home>/auth.json`` holds the credentials and is never opened, read or logged (ADR 0007 §6). Only the
  ``sessions`` directory is read, and only its newest few day directories.
- Nothing escapes: ``discover``, ``list_models``, ``read_quota`` and ``dispatch`` report failures in their return
  values (ADR 0011 §1).

A ref that is not itself a listed model but ends in an effort suffix names that model at that effort:
``codex:gpt-6-luna-high`` runs ``-m gpt-6-luna -c model_reasoning_effort="high"``. A listed slug is passed unchanged.

Session resume is not implemented yet: ``capabilities.session_resume`` is False and a request that carries a
``resume_session_id`` is denied instead of silently starting a new session.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import osplatform, paths
from agi_maestro.backends.base import (
    _REF_RE,
    UNKNOWN_FAMILY,
    AdvisorSupport,
    AdvisorTurnResult,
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
    canonical_line,
    compose_initial_prompt,
    plain_text_turn,
)
from agi_maestro.redaction import redact_text

NAME = "codex"
QUOTA_POOL = "codex"
SESSION_SOURCE = "codex session log"

# The advisor's permission modes (ADR 0019 §3.6): Codex has no permission tool, so it offers Read and Full only, and
# Full is its `danger-full-access` sandbox. The program's mode name -> the CLI's own `--sandbox` values.
ADVISOR_PERMISSION_MODE_VALUES: dict[str, tuple[str, ...]] = {"full": ("danger-full-access",)}
# The flag whose choices say which sandbox modes the installed CLI knows, and how long reading its help may take.
SANDBOX_FLAG = "--sandbox"
HELP_TIMEOUT_SECONDS = 10
_CHOICES_RE = re.compile(r"possible values:\s*([^\]\n]*)", re.IGNORECASE)
# One option line of a clap help text: at most a few spaces of indent, an optional short flag, then the long one. A
# continuation line is indented under the description column, so it never matches, and a mention of the flag inside
# another option's description is not an option line either.
_OPTION_LINE_RE = re.compile(r"^\s{0,8}(?:-[A-Za-z0-9],\s*)?--[A-Za-z0-9][A-Za-z0-9-]*")
_SANDBOX_LINE_RE = re.compile(r"^\s{0,8}(?:-[A-Za-z0-9],\s*)?--sandbox\b")


def _section_header(line: str) -> bool:
    """Whether a help line opens a new section (``Commands:``, ``Examples:``) rather than continuing a description."""
    return bool(line.strip()) and not line[:1].isspace() and line.rstrip().endswith(":")

_EFFORT_SUFFIXES = ("low", "medium", "high", "xhigh", "max", "ultra")
_PROBE_TIMEOUT_SECONDS = 60
_MAX_DAY_DIRS = 7          # the newest week of session directories is enough for the newest run
_MAX_SESSION_FILES = 200
_STDERR_TAIL_CHARS = 2000

_NOT_LOGGED_IN = ("not logged in", "not logged-in", "logged out", "no credentials", "not authenticated")
_LOGGED_IN = ("logged in", "logged-in", "signed in")
# Failure markers are phrases, never bare words or bare numbers: "login" in a path or "429" in a line number is not
# an HTTP status, and a wrong AUTH_REQUIRED or UNAVAILABLE makes a non-retryable failure fall back.
_QUOTA_MARKERS = ("usage limit", "rate limit", "quota", "too many requests")
_AUTH_MARKERS = (*_NOT_LOGGED_IN, "please log in", "run codex login", "authentication required", "unauthorized")
_UNAVAILABLE_MARKERS = ("connection refused", "connection reset", "connection aborted", "stream disconnected",
                        "service unavailable", "bad gateway", "gateway timeout", "internal server error")
# An HTTP status counts only with its context ("HTTP 503", "status 429", "error code 401") or its reason phrase.
_HTTP_STATUS_RE = re.compile(
    r"\b(?:http(?:\s+status|/\d(?:\.\d)?)?|status(?:\s+code)?|error\s+code)\s*[:=]?\s*(\d{3})\b"
)


@dataclass(frozen=True)
class ExecEvents:
    """What ``codex exec --json`` printed on stdout."""

    thread_id: str | None = None
    text: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    error_message: str = ""
    turn_failed: bool = False


def parse_events(stdout: str) -> ExecEvents:
    """Read the JSONL event stream of ``codex exec --json``; unknown event types and malformed lines are ignored."""
    thread_id: str | None = None
    text = ""
    input_tokens = output_tokens = thinking_tokens = 0
    error_message = ""
    turn_failed = False
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, Mapping):
            continue
        kind = event.get("type")
        if kind == "thread.started":
            thread_id = _text(event.get("thread_id")) or thread_id
        elif kind == "item.completed":
            item = event.get("item")
            if isinstance(item, Mapping) and item.get("type") == "agent_message":
                message = _text(item.get("text"))
                if message:
                    text = message
        elif kind == "turn.completed":
            usage = event.get("usage")
            if isinstance(usage, Mapping):
                input_tokens = _count(usage.get("input_tokens"))
                output_tokens = _count(usage.get("output_tokens"))
                thinking_tokens = _count(usage.get("reasoning_output_tokens"))
        elif kind == "error":
            error_message = _text(event.get("message")) or error_message
        elif kind == "turn.failed":
            turn_failed = True
            error = event.get("error")
            if isinstance(error, Mapping):
                error_message = _text(error.get("message")) or error_message
    return ExecEvents(thread_id=thread_id, text=text, input_tokens=input_tokens, output_tokens=output_tokens,
                      thinking_tokens=thinking_tokens, error_message=error_message, turn_failed=turn_failed)


# --- the advisor (ADR 0013 §2-§3) -----------------------------------------------------------------------------------


def _toml_string(value: str) -> str:
    """A TOML basic string. JSON's escaping is TOML's for the characters a path, an argument or a token holds."""
    return json.dumps(str(value), ensure_ascii=False)


def _toml_array(values: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_string(value) for value in values) + "]"


def _toml_inline_table(values: Mapping[str, str]) -> str:
    return "{" + ", ".join(f"{_toml_string(key)} = {_toml_string(value)}" for key, value in values.items()) + "}"


def advisor_mcp_overrides(mcp: McpAttachData) -> list[str]:
    """The ``-c`` overrides that attach the AGI Maestro server for one launch (ADR 0013 §3).

    ``-c`` overrides ``~/.codex/config.toml`` and its values are TOML: the command is a string, the arguments an array
    of strings and the environment an inline table.
    """
    prefix = f"mcp_servers.{mcp.server_name}"
    return [
        "-c", f"{prefix}.command={_toml_string(mcp.command)}",
        "-c", f"{prefix}.args={_toml_array(mcp.args)}",
        "-c", f"{prefix}.env={_toml_inline_table(mcp.env)}",
    ]


def advisor_interactive_command(
    *,
    executable: str | Path,
    model: str | None,
    instructions_text: str,
    instructions_file: Path | None,
    mcp: McpAttachData,
    cwd: Path,
) -> list[str]:
    """``codex -m <model> -c mcp_servers.agi-maestro...`` (ADR 0013 §3).

    Codex takes no system-prompt flag, so the instructions open the prompt: the interactive form starts the CLI with
    them as its first message.
    """
    command = [str(executable)]
    if model:
        command += ["-m", model]
    command += advisor_mcp_overrides(mcp)
    command.append(compose_initial_prompt(instructions_text, ""))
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
    """``codex exec -m <model> <same -c overrides> --sandbox read-only <question>`` (ADR 0013 §3)."""
    command = [str(executable), "exec"]
    if model:
        command += ["-m", model]
    command += advisor_mcp_overrides(mcp)
    command += ["--sandbox", "read-only", compose_initial_prompt(instructions_text, prompt)]
    return command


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
    """``codex exec -m <model> <same -c overrides> --skip-git-repo-check --sandbox danger-full-access <question>``.

    Codex has no permission tool and no extra-directories flag, so it offers Read and Full only: Full is its
    ``danger-full-access`` sandbox, and the turn runs in the folder the program owns inside the data directory. The
    listed folders are the owner's declaration of where the advisor works; Codex's full sandbox can reach anything,
    which is what Full means, and the Settings screen says so next to the mode. ``--skip-git-repo-check`` is what
    ``CodexBackend._command`` passes too: the turn's working directory is a folder the program made, never a trusted
    git repository, and ``codex exec`` refuses to run outside one without it.
    """
    command = [str(executable), "exec"]
    if model:
        command += ["-m", model]
    command += advisor_mcp_overrides(mcp)
    command += ["--skip-git-repo-check"]
    command += ["--sandbox", "danger-full-access", compose_initial_prompt(instructions_text, prompt)]
    return command


def parse_advisor_one_shot(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
    """One ``ask`` run as a turn: ``codex exec`` prints its answer as plain text, so the answer is its stdout."""
    return plain_text_turn(stdout, stderr, returncode, cli="codex")


def _flag_help_text(lines: list[str], index: int) -> str:
    """One option's whole description block: its own line and every continuation line under it.

    clap wraps a long description over as many lines as the terminal needs, so the possible values of ``--sandbox``
    are usually on the lines after the flag, not on it. The block ends at the next option line or at a section header,
    so another option's description is never read as this one's.
    """
    block = [lines[index]]
    for line in lines[index + 1:]:
        if _OPTION_LINE_RE.match(line) or _section_header(line):
            break
        block.append(line)
    return " ".join(part.strip() for part in block if part.strip())


def parse_permission_modes(help_text: str) -> tuple[str, ...]:
    """The values the CLI's ``--sandbox`` flag lists, from its own ``--help`` text (ADR 0019 §3.6).

    The help prints the flag with its possible values, as ``--sandbox <SANDBOX_MODE>  [possible values: read-only,
    workspace-write, danger-full-access]``, wrapped over as many lines as the terminal needs. The flag's whole
    description block is read, so a wrapped list is read whole, and only the block of the option line itself is read,
    so another flag's values are never mistaken for this one. A help text that does not name the flag answers nothing,
    which offers Read alone.
    """
    lines = (help_text or "").splitlines()
    for index, line in enumerate(lines):
        if not _SANDBOX_LINE_RE.match(line):
            continue
        match = _CHOICES_RE.search(_flag_help_text(lines, index))
        if match is None:
            continue
        # clap prints the values unquoted and comma-separated; a quoted list is read the same way.
        values = tuple(
            part.strip().strip("\"'") for part in match.group(1).split(",") if part.strip().strip("\"'")
        )
        if values:
            return values
    return ()


def codex_permission_modes(
    executable: str | Path | None,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    timeout_seconds: int = HELP_TIMEOUT_SECONDS,
) -> tuple[str, ...]:
    """Ask the installed CLI which ``--sandbox`` values it knows, and answer them.

    ``codex exec --help`` is the only way to know: a mode the installed CLI does not list is not offered (ADR 0019
    §3.1). A CLI that cannot be found, cannot be run or prints no values answers nothing, so the panel offers Read
    alone instead of passing a flag the CLI would refuse. ``runner`` is the seam a test injects.
    """
    if executable is None:
        return ()
    run = runner or subprocess.run
    try:
        proc = run(
            [str(executable), "exec", "--help"],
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
    return parse_permission_modes(str(getattr(proc, "stdout", "") or ""))


class CodexBackend(Backend):
    """The OpenAI Codex CLI. Every external effect is injectable, so tests never start ``codex``."""

    name = NAME
    # The [backends.codex] keys of config.toml: config key -> (init keyword, type).
    SETTINGS: Mapping[str, tuple[str, type]] = {"timeout_seconds": ("timeout_seconds", int)}

    def __init__(
        self,
        *,
        executable: str | Path | None = None,
        codex_home: Path | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        timeout_seconds: int = 600,
    ) -> None:
        self._executable = Path(executable) if executable is not None else None
        self._home = Path(codex_home) if codex_home is not None else None
        self._runner = runner or subprocess.run
        self.timeout_seconds = max(1, int(timeout_seconds))
        # What `codex exec --help` listed for `--sandbox`, read once (ADR 0019 §3.6).
        self._permission_modes: tuple[str, ...] | None = None

    # --- facts -----------------------------------------------------------------------------------------------------

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(
            read_only_mode=True,
            native_schema_output=True,
            read_only_search=True,
            attestation=AttestationLevel.CLI_STREAM,
            session_resume=False,  # ``codex exec`` has no resume flag here; a resume request is denied
            web_access=False,
            reports_cost=False,
        )

    def advisor_support(self) -> AdvisorSupport | None:
        """Codex can be the advisor: ``-c`` overrides attach the server, and the instructions open the prompt.

        It offers Read and Full only (ADR 0019 §3.6): it has no permission tool, so there is no card to answer, and
        its sandbox modes map to the two ends of the ladder. ``permission_modes`` answers the values its CLI lists,
        which is what the panel offers.
        """
        return AdvisorSupport(
            mcp_attach=McpAttach.FLAG,
            instructions=InstructionsMode.INITIAL_PROMPT,
            interactive_command=advisor_interactive_command,
            one_shot_command=advisor_one_shot_command,
            parse_one_shot=parse_advisor_one_shot,
            permission_mode_values=ADVISOR_PERMISSION_MODE_VALUES,
            permission_modes=self.permission_modes,
            acting_command=advisor_acting_command,
        )

    def permission_modes(self) -> tuple[str, ...]:
        """The sandbox values this machine's ``codex`` lists, read once per backend instance.

        ``codex exec --help`` prints the ``--sandbox`` choices; a CLI that cannot be asked answers nothing, and the
        panel then offers Read alone. The probe goes through the backend's own runner, so a test never starts a CLI.
        """
        if self._permission_modes is None:
            self._permission_modes = codex_permission_modes(
                self._resolve_executable(), runner=self._runner
            )
        return self._permission_modes

    def advisor_executable(self) -> Path | None:
        return self._resolve_executable()

    def discover(self) -> Discovery:
        try:
            return self._discover()
        except Exception as exc:  # never raises (ADR 0011 §1)
            detail = redact_text(f"{type(exc).__name__}: {exc}")
            return Discovery(backend=self.name, installed=False, notes=(f"discovery failed: {detail}",))

    def read_version(self) -> str | None:
        """``codex --version`` only: the version check never asks the login status or reads the session log."""
        try:
            executable = self._resolve_executable()
            return self._version(executable) if executable is not None else None
        except Exception:  # noqa: BLE001 - a version probe never raises
            return None

    def list_models(self) -> list[ModelInfo]:
        try:
            return self._list_models()
        except Exception:
            return []

    def read_quota(self) -> list[QuotaReading]:
        try:
            return self._read_quota()
        except Exception:
            return [QuotaReading.unknown(QUOTA_POOL, source=SESSION_SOURCE)]

    # --- discovery -------------------------------------------------------------------------------------------------

    def _discover(self) -> Discovery:
        executable = self._resolve_executable()
        if executable is None:
            return Discovery(backend=self.name, installed=False, notes=("codex executable not found",))
        version = self._version(executable)
        logged_in = self._login_status(executable)
        limits, session_path = self._newest_rate_limits()
        plan = _text(limits.get("plan_type")) if limits is not None else None
        if plan is not None and session_path is not None:
            notes = (f"plan {plan!r} read from the newest token_count in {session_path}",)
        else:
            notes = ("plan unknown: no session log with rate limits",)
        return Discovery(backend=self.name, installed=True, executable=executable, version=version,
                         logged_in=logged_in, plan=plan, features=(), notes=notes)

    def _version(self, executable: Path) -> str | None:
        proc = self._run([str(executable), "--version"])
        if proc is None or proc.returncode != 0:
            return None
        return _first_line(proc.stdout)

    def _login_status(self, executable: Path) -> bool | None:
        """``codex login status`` prints "Logged in using ChatGPT" on stderr with exit 0. Anything else is unknown
        unless the text clearly says the user is not logged in."""
        proc = self._run([str(executable), "login", "status"])
        if proc is None:
            return None
        text = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
        if any(marker in text for marker in _NOT_LOGGED_IN):
            return False
        if proc.returncode == 0 and any(marker in text for marker in _LOGGED_IN):
            return True
        return None

    def _list_models(self) -> list[ModelInfo]:
        executable = self._resolve_executable()
        if executable is None:
            return []
        proc = self._run([str(executable), "debug", "models"])
        if proc is None or proc.returncode != 0:
            return []
        try:
            payload = json.loads(proc.stdout or "")
        except ValueError:
            return []
        entries = payload.get("models") if isinstance(payload, Mapping) else None
        if not isinstance(entries, list):
            return []
        models: list[ModelInfo] = []
        for entry in entries:
            if not isinstance(entry, Mapping) or entry.get("visibility") != "list":
                continue
            slug = _text(entry.get("slug"))
            if slug is None:
                continue
            try:
                models.append(ModelInfo(
                    ref=f"{self.name}:{slug}",
                    provider_model_id=slug,
                    family=_family_for(slug),
                    line=canonical_line(slug),
                    effort=_text(entry.get("default_reasoning_level")),
                    context_tokens=_count(entry.get("context_window")) or None,
                    quota_pool=QUOTA_POOL,
                ))
            except ValueError:  # a slug ModelInfo refuses is not a model this backend can offer
                continue
        return models

    def _read_quota(self) -> list[QuotaReading]:
        limits, _ = self._newest_rate_limits()
        if limits is None:
            return [QuotaReading.unknown(QUOTA_POOL, source=SESSION_SOURCE)]
        readings: list[QuotaReading] = []
        for key in ("primary", "secondary"):
            window = limits.get(key)
            if not isinstance(window, Mapping):
                continue
            used = _percent(window)
            label = _window_label(window.get("window_minutes"))
            if used is None or label is None:
                continue
            readings.append(QuotaReading(
                pool=QUOTA_POOL,  # every window draws from the one pool the models name; the window is its own field
                percent_left=max(0.0, min(100.0, 100.0 - used)),
                resets_at=_iso_utc(window.get("resets_at")),
                source=f"{SESSION_SOURCE} ({label} window)",
                window=label,
            ))
        return readings or [QuotaReading.unknown(QUOTA_POOL, source=SESSION_SOURCE)]

    # --- dispatch --------------------------------------------------------------------------------------------------

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        started = time.monotonic()
        try:
            return self._dispatch(request, started)
        except Exception as exc:  # never raises (ADR 0011 §1)
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message=redact_text(f"{type(exc).__name__}: {exc}"),
                duration_seconds=_elapsed(started),
            )

    def _dispatch(self, request: DispatchRequest, started: float) -> DispatchResult:
        backend, _, slug = request.model_ref.partition(":")
        if not _REF_RE.fullmatch(request.model_ref) or backend != self.name or not slug:
            return self._denied(request, started,
                                f"codex dispatch needs a 'codex:<model>' ref, got {request.model_ref!r}")
        if not request.read_only:
            return self._denied(request, started, "codex write dispatch arrives in phase 3")
        if request.resume_session_id is not None:
            return self._denied(request, started, "codex resume is not supported yet")
        executable = self._resolve_executable()
        if executable is None:
            return DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model=request.model_ref,
                                  error_message="codex executable not found",
                                  duration_seconds=_elapsed(started))
        model, effort = self._model_and_effort(slug)
        timeout = max(1, int(request.timeout_seconds or self.timeout_seconds))
        with tempfile.TemporaryDirectory(prefix="agi-maestro-codex-", ignore_cleanup_errors=True) as tmp:
            tmpdir = Path(tmp)
            schema_path: Path | None = None
            if request.json_schema is not None:
                schema_path = tmpdir / "schema.json"
                schema_path.write_text(json.dumps(dict(request.json_schema), ensure_ascii=False), encoding="utf-8")
            last_message_path = tmpdir / "last-message.txt"
            command = self._command(executable, request.cwd, model, effort, schema_path, last_message_path)
            try:
                proc = self._runner(
                    command,
                    cwd=str(request.cwd),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    input=request.prompt,
                    env=self._child_env(),
                    **osplatform.no_window_kwargs(),
                )
            except subprocess.TimeoutExpired as exc:
                return DispatchResult(status=DispatchStatus.TIMEOUT, requested_model=request.model_ref,
                                      text=parse_events(_as_text(exc.stdout)).text,
                                      error_message=f"codex timed out after {timeout}s",
                                      stderr_tail=_tail(_as_text(exc.stderr)),
                                      duration_seconds=_elapsed(started))
            except OSError as exc:
                return DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model=request.model_ref,
                                      error_message=redact_text(f"{type(exc).__name__}: {exc}"),
                                      duration_seconds=_elapsed(started))
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            events = parse_events(stdout)
            text = events.text or _read_last_message(last_message_path)
            session = self._session_for_thread(events.thread_id)
            records = session[1] if session is not None else []
            observed = _observed_model(records)
            limits = _rate_limits(records)
            rate_limit_reached = _text(limits.get("rate_limit_reached_type")) if limits is not None else None
            run_ok = bool(proc.returncode == 0 and text and not events.error_message and not events.turn_failed)

            # An intermediate answer is not a success: a failed turn, an error event or a reached rate limit makes the
            # run a failure even when the CLI exits 0.
            if run_ok and rate_limit_reached is None:
                status = DispatchStatus.OK
            else:
                status = _failure_status(f"{events.error_message}\n{stderr}", rate_limit_reached)

            if limits is None and not run_ok:
                # A run that failed before writing its own rate limits: the newest earlier record still tells a quota
                # stop apart, but only while its window has not reset, and only when this run's own text names no
                # other cause. Used for the status and the retry hint, never for attestation.
                prior, _ = self._newest_rate_limits()
                prior_retry = _retry_after(prior)
                if prior is not None and prior_retry is not None and prior_retry > 0:
                    limits = prior
                    if status is DispatchStatus.FAILED and _text(prior.get("rate_limit_reached_type")) is not None:
                        status = DispatchStatus.QUOTA_EXHAUSTED
            attestation = AttestationLevel.REQUESTED_ONLY
            observed_family = UNKNOWN_FAMILY
            observed_line = ""
            if observed is not None:
                attestation = AttestationLevel.CLI_STREAM
                observed_family = _family_for(observed)
                observed_line = canonical_line(observed)
                if status is DispatchStatus.OK and observed.lower() != model.lower():
                    # A run that failed for another reason keeps that status: quota and auth are what the dispatcher
                    # must act on, and the observed model is still reported.
                    status = DispatchStatus.MODEL_SUBSTITUTED

            structured_output = None
            if request.json_schema is not None and text:
                try:
                    structured_output = json.loads(text)
                except ValueError:
                    structured_output = None

            details: dict[str, Any] = {}
            if limits is not None:
                plan = _text(limits.get("plan_type"))
                if plan is not None:
                    details["plan_type"] = plan
                if rate_limit_reached is not None:
                    details["rate_limit_reached_type"] = rate_limit_reached
                used = _percent(limits.get("primary"))
                if used is not None:
                    details["used_percent"] = used

            if status is DispatchStatus.OK:
                error_message = ""
            elif status is DispatchStatus.MODEL_SUBSTITUTED:
                error_message = f"codex ran {observed!r} instead of {model!r}"
            else:
                error_message = (redact_text(events.error_message) or redact_text(_last_line(stderr))
                                 or ("codex reported a failed turn" if events.turn_failed
                                     else f"codex exited with code {proc.returncode}"))

            return DispatchResult(
                status=status,
                requested_model=request.model_ref,
                observed_model=observed,
                observed_family=observed_family,
                observed_line=observed_line,
                attestation=attestation,
                text=text,
                structured_output=structured_output,
                input_tokens=events.input_tokens,
                output_tokens=events.output_tokens,
                thinking_tokens=events.thinking_tokens,
                duration_seconds=_elapsed(started),
                retry_after_seconds=_retry_after(limits) if status is DispatchStatus.QUOTA_EXHAUSTED else None,
                session_id=events.thread_id,
                exit_code=proc.returncode,
                error_message=error_message,
                stderr_tail=_tail(stderr),
                details=details,
            )

    def _denied(self, request: DispatchRequest, started: float, message: str) -> DispatchResult:
        return DispatchResult(status=DispatchStatus.POLICY_DENIED, requested_model=request.model_ref,
                              error_message=message, duration_seconds=_elapsed(started))

    def _command(self, executable: Path, cwd: Path, model: str, effort: str | None,
                 schema_path: Path | None, last_message_path: Path) -> list[str]:
        command = [str(executable), "exec", "--json", "--skip-git-repo-check", "-s", "read-only", "-C", str(cwd),
                   "-m", model]
        if effort is not None:
            command += ["-c", f'model_reasoning_effort="{effort}"']
        if schema_path is not None:
            command += ["--output-schema", str(schema_path)]
        command += ["-o", str(last_message_path), "-"]
        return command

    def _model_and_effort(self, slug: str) -> tuple[str, str | None]:
        """The ``-m`` value and the effort to pass separately. A listed slug is a model of its own; an unlisted slug
        that ends in an effort suffix names its base model at that effort."""
        base, sep, effort = slug.rpartition("-")
        if not sep or not base or effort not in _EFFORT_SUFFIXES:
            return slug, None
        if slug in self._listed_slugs():
            return slug, None
        return base, effort

    def _listed_slugs(self) -> frozenset[str]:
        return frozenset(info.provider_model_id for info in self.list_models())

    # --- the CLI and its session log -------------------------------------------------------------------------------

    def _resolve_executable(self) -> Path | None:
        """The injected executable (an explicit override, trusted as given) or ``codex`` on PATH."""
        if self._executable is not None:
            return self._executable
        found = shutil.which(NAME)
        return Path(found) if found else None

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str] | None:
        try:
            return self._runner(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                timeout=_PROBE_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL, env=self._child_env(),
                                **osplatform.no_window_kwargs())
        except (OSError, subprocess.SubprocessError):
            return None

    def _child_env(self) -> dict[str, str] | None:
        """The environment of a child ``codex``: the inherited one plus ``CODEX_HOME`` when this backend reads a home
        the CLI would not find by itself (an injected home or ``AGI_MAESTRO_CODEX_HOME``). ``None`` inherits."""
        if self._home is None and not paths.codex_home_overridden():
            return None
        home = self._home if self._home is not None else paths.codex_home()
        return {**os.environ, "CODEX_HOME": str(home)}

    def _sessions_root(self) -> Path:
        home = self._home if self._home is not None else paths.codex_home()
        return home / "sessions"

    def _session_files(self) -> list[Path]:
        return _recent_session_files(self._sessions_root())

    def _session_for_thread(self, thread_id: str | None) -> tuple[Path, list[Mapping[str, Any]]] | None:
        """The session file of exactly this thread, with its records: the name ends in ``-<thread_id>.jsonl`` and the
        file's own ``session_meta`` names the same id, so a partial or malformed id matches nothing."""
        if not thread_id:
            return None
        suffix = f"-{thread_id}.jsonl"
        for path in self._session_files():
            if not path.name.endswith(suffix):
                continue
            records = _read_jsonl(path)
            if _session_id(records) == thread_id:
                return path, records
        return None

    def _newest_rate_limits(self) -> tuple[Mapping[str, Any] | None, Path | None]:
        """The newest ``rate_limits`` block of the newest session file that has one: a run that failed before its
        ``token_count`` must not hide the quota an earlier run recorded."""
        for path in self._session_files():
            limits = _rate_limits(_read_jsonl(path))
            if limits is not None:
                return limits, path
        return None, None


# --- the session log -----------------------------------------------------------------------------------------------

def _recent_session_files(root: Path) -> list[Path]:
    """Session files, newest first, from the newest few day directories, so a long history stays fast. A symlink is
    never followed: a link to ``auth.json`` must not be read as a session log."""
    files: list[Path] = []
    for day in _recent_day_dirs(root, _MAX_DAY_DIRS):
        try:
            entries = sorted(
                (p for p in day.iterdir() if p.is_file() and not p.is_symlink() and p.name.startswith("rollout-")
                 and p.name.endswith(".jsonl")),
                key=lambda p: p.name, reverse=True,
            )
        except OSError:
            continue
        files.extend(entries)
        if len(files) >= _MAX_SESSION_FILES:
            break
    return files[:_MAX_SESSION_FILES]


def _recent_day_dirs(root: Path, limit: int) -> list[Path]:
    """``sessions/YYYY/MM/DD`` directories, newest first, at most ``limit`` of them."""
    days: list[Path] = []
    for year in _numeric_dirs(root):
        for month in _numeric_dirs(year):
            for day in _numeric_dirs(month):
                days.append(day)
                if len(days) >= limit:
                    return days
    return days


def _numeric_dirs(parent: Path) -> list[Path]:
    try:
        return sorted((p for p in parent.iterdir() if p.is_dir() and not p.is_symlink() and p.name.isdigit()),
                      key=lambda p: p.name, reverse=True)
    except OSError:
        return []


def _read_jsonl(path: Path) -> list[Mapping[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    records: list[Mapping[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, Mapping):
            records.append(record)
    return records


def _session_id(records: Sequence[Mapping[str, Any]]) -> str | None:
    """The id of the ``session_meta`` record: the session file's own identity, not its name."""
    for record in records:
        if record.get("type") != "session_meta":
            continue
        payload = record.get("payload")
        if isinstance(payload, Mapping):
            return _text(payload.get("id"))
    return None


def _rate_limits(records: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The newest ``rate_limits`` block of a session file (the payload of an ``event_msg`` ``token_count``)."""
    for record in reversed(records):
        payload = record.get("payload")
        if record.get("type") != "event_msg" or not isinstance(payload, Mapping):
            continue
        if payload.get("type") != "token_count":
            continue
        limits = payload.get("rate_limits")
        if isinstance(limits, Mapping):
            return limits
    return None


def _observed_model(records: Sequence[Mapping[str, Any]]) -> str | None:
    """The model of the newest ``turn_context``: the model that actually ran."""
    for record in reversed(records):
        payload = record.get("payload")
        if record.get("type") == "turn_context" and isinstance(payload, Mapping):
            model = _text(payload.get("model"))
            if model is not None:
                return model
    return None


# --- small helpers -------------------------------------------------------------------------------------------------

def _failure_status(text: str, rate_limit_reached: str | None) -> DispatchStatus:
    """The status of a failed run. Only contextual markers count: a bare number or a bare word is not an HTTP status,
    and a wrong AUTH_REQUIRED or UNAVAILABLE makes a non-retryable failure fall back."""
    lowered = (text or "").lower()
    if rate_limit_reached is not None or any(marker in lowered for marker in _QUOTA_MARKERS):
        return DispatchStatus.QUOTA_EXHAUSTED
    if any(marker in lowered for marker in _AUTH_MARKERS):
        return DispatchStatus.AUTH_REQUIRED
    for code in _HTTP_STATUS_RE.findall(lowered):
        if code == "429":
            return DispatchStatus.QUOTA_EXHAUSTED
        if code in ("401", "403"):
            return DispatchStatus.AUTH_REQUIRED
        if code.startswith("5"):
            return DispatchStatus.UNAVAILABLE
    if any(marker in lowered for marker in _UNAVAILABLE_MARKERS):
        return DispatchStatus.UNAVAILABLE
    return DispatchStatus.FAILED


def _retry_after(limits: Mapping[str, Any] | None) -> int | None:
    """Seconds until the exhausted window resets: the window the CLI names, else one at 100%, else the first."""
    if limits is None:
        return None
    reached = _text(limits.get("rate_limit_reached_type"))
    if reached in ("primary", "secondary"):
        return _seconds_until(limits.get(reached))
    for key in ("primary", "secondary"):
        used = _percent(limits.get(key))
        if used is not None and used >= 100.0:
            return _seconds_until(limits.get(key))
    for key in ("primary", "secondary"):
        seconds = _seconds_until(limits.get(key))
        if seconds is not None:
            return seconds
    return None


def _seconds_until(window: Any) -> int | None:
    if not isinstance(window, Mapping):
        return None
    resets_at = _finite_number(window.get("resets_at"))
    if resets_at is None:
        return None
    return max(0, int(resets_at - time.time()))


def _family_for(model: str | None) -> str:
    return "gpt" if (model or "").strip().lower().startswith("gpt-") else UNKNOWN_FAMILY


def _window_label(minutes: Any) -> str | None:
    """The label of a rate-limit window: the names ``quota_capacity.WINDOW_LENGTHS`` knows, so the dashboard shows a
    window and the small-pool rule reads it, instead of a raw ``10080m`` it can make nothing of."""
    value = _finite_number(minutes)
    if value is None or value < 1:
        return None
    whole = int(value)
    if whole == 43200:
        return "30d"
    if whole == 10080:
        return "weekly"
    if whole == 1440:
        return "daily"
    if whole == 300:
        return "5h"
    return f"{whole}m"


def _iso_utc(epoch: Any) -> str | None:
    value = _finite_number(epoch)
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _percent(window: Any) -> float | None:
    if not isinstance(window, Mapping):
        return None
    return _finite_number(window.get("used_percent"))


def _finite_number(value: Any) -> float | None:
    """A finite number, or None: ``json.loads`` accepts ``NaN`` and ``Infinity``, which no arithmetic here survives."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _first_line(text: str | None) -> str | None:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return None


def _last_line(text: str | None) -> str:
    for line in reversed((text or "").splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _as_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value if isinstance(value, str) else ""


def _tail(text: str | None) -> str:
    return redact_text(text)[-_STDERR_TAIL_CHARS:]


def _read_last_message(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _elapsed(started: float) -> float:
    return round(time.monotonic() - started, 3)
