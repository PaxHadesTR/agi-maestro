"""Mistral Vibe CLI backend (ADR 0011).

Adapts the ``vibe`` CLI (verified on vibe 3.1.0) to :class:`agi_maestro.backends.base.Backend`.
All external effects (subprocess runner, executable path, vibe home, model cache path) are injectable
so unit tests never invoke the real CLI or touch user files.

The model list is one entry per provider model and reasoning setting (:func:`_one_entry_per_model`): vibe 3.2.7 lists
a model the owner configured under its own built-in alias (``deepseek-v4-1-flash-1017``) as well as under the owner's
``config.toml`` alias (``deepseek-v4-flash``), and those are one model, not two. The owner's alias is the ref that is
kept and dispatched, and the discovery notes say which alias was left out.

Three sources are read, in this order of trust: the owner's ``config.toml``, the cache of what this program's own runs
saw vibe report, and vibe's own ``model_catalog_cache.json``. The last one is what a fresh installation has, so its
built-in models are listed before the first run of this program. Vibe's ``whoami_cache.json`` answers the plan and,
together with a login it still holds, the login state: both are caches vibe wrote itself, and no account field other
than the plan is ever read out of them.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import model_registry, osplatform, paths, redaction
from agi_maestro.backends.base import (
    canonical_line,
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
    UNKNOWN_FAMILY,
    WriteMode,
    compose_initial_prompt,
    model_identity,
    plain_text_turn,
)

DEFAULT_TIMEOUT_SECONDS = 300
SUBPROCESS_TIMEOUT_GRACE_SECONDS = 60
VERSION_TIMEOUT_SECONDS = 10
# Runaway guards, not budgets: a primary audit reads many files one read_file turn at a time (the orchestrator's
# experience: 150 turns and $5 never stop normal work).
DEFAULT_MAX_TURNS = 150
DEFAULT_MAX_PRICE_USD = 5.0
STDERR_TAIL_CHARS = 2000
MODEL_CACHE_FILENAME = "vibe-models.json"
# Vibe keeps its own built-in catalogue and the account facts in two cache files of its home directory, both as
# ``{fingerprint: {"stored_at_timestamp": <epoch>, "payload": {...}}}``: the newest entry is the current one. They are
# written by vibe itself, so they are what a fresh installation already has before the first run of this program.
MODEL_CATALOG_FILENAME = "model_catalog_cache.json"
WHOAMI_CACHE_FILENAME = "whoami_cache.json"
# The sealed OIDC tokens of a logged-in vibe, and the API key the CLI reads from its environment or from the ``.env``
# next to its own configuration: either one is a login this program may trust.
OIDC_TOKENS_FILENAME = "oidc_tokens.sealed.json"
API_KEY_ENV = "MISTRAL_API_KEY"
VIBE_ENV_FILENAME = ".env"

# The tools a run may use, by task kind (ADR 0012 §2). Vibe 3.1 tool names, from its config schema. A write run gets
# the file tools only: no bash, powershell, git_bash, web_search, web_fetch, task or skill is ever enabled, so the
# agent can read and edit files under --workdir and nothing else.
READ_ONLY_TOOLS: tuple[str, ...] = ("read_file",)
WRITE_TOOLS: tuple[str, ...] = ("read_file", "grep", "write_file", "edit")

_CAPABILITIES = Capabilities(
    read_only_mode=True,
    native_schema_output=False,
    read_only_search=False,
    attestation=AttestationLevel.CLI_STREAM,
    session_resume=True,
    # Vibe 3.1 lists web_search and web_fetch in its config schema, but a headless run does not offer them on the
    # accounts measured so far (2026-11-28: the model's tool search found no web tool), and every run here enables
    # only the file tools. So this backend cannot research the web; a capability check, not a name, keeps it out.
    web_access=False,
    reports_cost=True,
    # A write run enables read_file, grep, write_file and edit with --workdir and --auto-approve: file tools only,
    # confined to the request's cwd (ADR 0012 §2).
    write_mode=WriteMode.FILE_TOOLS,
)

_FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("deepseek-", "deepseek"),
    ("zai-glm-", "glm"),
    ("glm-", "glm"),
    ("mistral-", "mistral"),
    ("devstral-", "mistral"),
    ("magistral-", "mistral"),
    ("codestral-", "mistral"),
    ("ministral-", "mistral"),
)

_SUBSTITUTION_RE = re.compile(
    r"Model\s+'(?P<requested>[^']+)'\s+is\s+not\s+available\s*[-–—]\s*running\s+'(?P<actual>[^']+)'",
    re.IGNORECASE,
)

_HARMLESS_STDERR_RE = re.compile(
    r"^\s*reading api keys? from (?:the )?system keyring.*$",
    re.IGNORECASE | re.MULTILINE,
)

_AUTH_ERROR_RE = re.compile(
    r"\b(?:unauthorized|invalid[_\s]+api[_\s]+key|missing[_\s]+api[_\s]+key|no[_\s]+api[_\s]+key|"
    r"authentication\s+failed|not\s+authenticated)\b",
    re.IGNORECASE,
)

_QUOTA_ERROR_RE = re.compile(
    r"\b(?:429|rate[\s_-]*limit|too\s+many\s+requests|"
    r"insufficient[_\s]+(?:quota|balance|credits|funds)|"
    r"quota[\s_-]*(?:exceeded|exhausted))\b",
    re.IGNORECASE,
)

_JSON_FENCE_RE = re.compile(r"```json\s*(.*?)```", re.IGNORECASE | re.DOTALL)


QUOTA_POOL = "Mistral API"

# Hosting prefixes Mistral puts in front of other providers' model ids; the line is the model, not the host.
_HOSTING_PREFIXES = ("zai-",)


def vibe_line(provider_model_id: str) -> str:
    """The model line of a provider id: ``zai-glm-5-3`` is the ``glm-5-3`` line (ADR 0011 §1)."""
    low = provider_model_id.strip().lower()
    for prefix in _HOSTING_PREFIXES:
        if low.startswith(prefix):
            low = low[len(prefix):]
    return canonical_line(low)


def _with_observed_identity(result: DispatchResult) -> DispatchResult:
    """Fill the observed family and line from the provider id the CLI reported; unknown stays unknown."""
    if not result.observed_model:
        return result
    return replace(
        result,
        observed_family=_family_for_provider_id(result.observed_model),
        observed_line=vibe_line(result.observed_model),
    )


def _family_for_provider_id(provider_model_id: str) -> str:
    low = provider_model_id.strip().lower()
    for prefix, family in _FAMILY_PREFIXES:
        if low.startswith(prefix):
            return family
    return UNKNOWN_FAMILY


def _is_valid_alias(alias: Any) -> bool:
    if not isinstance(alias, str) or not alias:
        return False
    try:
        _, slug = model_registry.split_model_ref(f"vibe:{alias}")
    except model_registry.ModelRefError:
        return False
    return slug == alias


def _entry_provider_id(entry: Mapping[str, Any]) -> str | None:
    """The provider model an entry names (its ``name``), or ``None`` when it names none."""
    raw = entry.get("name")
    if not isinstance(raw, str) or not raw.strip():
        return None
    return raw.strip()


def _entry_effort(entry: Mapping[str, Any]) -> str | None:
    """The reasoning setting of an entry (its ``thinking``), or ``None`` when it sets none."""
    raw = entry.get("thinking")
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _identity_text(entry: Mapping[str, Any]) -> str:
    """``deepseek-v4-1-flash-1017 at thinking 'high'``: the model two aliases name, for a note."""
    provider = _entry_provider_id(entry) or "an unknown model"
    effort = _entry_effort(entry)
    return f"{provider} at thinking '{effort}'" if effort else f"{provider} with no thinking setting"


def _one_entry_per_model(
    entries: Mapping[str, Mapping[str, Any]], user_aliases: Sequence[str]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """One entry per provider model and reasoning setting: the user's own alias wins over vibe's built-in one.

    Vibe lists a model the owner configured twice: its built-in alias is the provider model id
    (``deepseek-v4-1-flash-1017``), and the owner's ``config.toml`` names the same provider model at the same
    ``thinking`` as ``deepseek-v4-flash``. They are one model, so only the owner's alias is listed: it is the ref that
    dispatches through the owner's configuration, and vibe resolves it to that very provider model. A different
    ``thinking`` is a different model (the owner's ``deepseek-v4-flash-max`` at ``max``) and both stay. Two user
    aliases for one model and effort: the first in the file order of ``config.toml`` is kept, because there is no
    reason to prefer the other, and the other is noted for the discovery notes.

    ``user_aliases`` is the file order; ``entries`` is every alias the cached list and the config know, the config
    having won on its own aliases. Only an entry ``list_models`` would list (a valid alias naming a provider model)
    takes part, so an unusable alias can never hide the built-in entry that still works.
    """
    configured = set(user_aliases)
    chosen: dict[tuple[str, str], str] = {}
    notes: list[str] = []
    for alias in user_aliases:
        entry = entries.get(alias)
        if not isinstance(entry, Mapping) or not _is_valid_alias(alias):
            continue
        identity = model_identity(_entry_provider_id(entry), _entry_effort(entry))
        if identity is None:
            continue
        first = chosen.get(identity)
        if first is None:
            chosen[identity] = alias
            continue
        notes.append(
            f"alias '{alias}' is the same model as '{first}' ({_identity_text(entry)}); only '{first}' is listed"
        )
    listed: dict[str, dict[str, Any]] = {}
    for alias, entry in entries.items():
        if not isinstance(entry, Mapping) or not _is_valid_alias(alias):
            continue
        identity = model_identity(_entry_provider_id(entry), _entry_effort(entry))
        first = chosen.get(identity) if identity is not None else None
        if alias in configured:
            # A configured alias is listed when it is the first one of its model; the others are already noted.
            if first == alias:
                listed[alias] = dict(entry)
            continue
        if first is not None:
            notes.append(
                f"vibe lists '{alias}' as the same model as your alias '{first}' "
                f"({_identity_text(entry)}); only yours is listed"
            )
            continue
        listed[alias] = dict(entry)
    return listed, notes


def _as_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_optional_positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _as_optional_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _scrub_stderr_tail(stderr: str | bytes | None) -> str:
    if not stderr:
        return ""
    text = stderr if isinstance(stderr, str) else stderr.decode("utf-8", errors="replace")
    return redaction.redact_text(text)[-STDERR_TAIL_CHARS:]


def _strip_harmless_stderr(stderr: str) -> str:
    return _HARMLESS_STDERR_RE.sub("", stderr)


def _build_prompt(prompt: str, json_schema: Mapping[str, Any] | None) -> str:
    if json_schema is None:
        return prompt
    schema_text = json.dumps(dict(json_schema), ensure_ascii=False, indent=2, sort_keys=True)
    return (
        f"{prompt.rstrip()}\n\n"
        "Reply with ONLY a single JSON object (no extra text or markdown) matching this JSON Schema:\n"
        f"{schema_text}\n"
    )


def _extract_answer_text(stdout: str) -> str:
    """Extract the final assistant text from Vibe's ``--output json`` journal array."""
    if not stdout or not stdout.strip():
        return ""
    try:
        entries = json.loads(stdout)
    except json.JSONDecodeError:
        return ""
    if not isinstance(entries, list):
        return ""
    for entry in reversed(entries):
        if not isinstance(entry, Mapping) or entry.get("role") != "assistant":
            continue
        content = entry.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                item["text"]
                for item in content
                if isinstance(item, Mapping)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ]
            if parts:
                return "".join(parts)
    return ""


def _extract_json_output(text: str) -> Any:
    """Parse structured JSON from assistant text: whole text, else first ```json fence, else outermost {...}."""
    if not text or not text.strip():
        return None
    stripped = text.strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass

    fence_match = _JSON_FENCE_RE.search(text)
    if fence_match:
        candidate = fence_match.group(1).strip()
        if candidate:
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass
    return None


def _parse_iso_duration(started_at: Any, ended_at: Any) -> float | None:
    if not isinstance(started_at, str) or not isinstance(ended_at, str):
        return None
    try:
        start_dt = datetime.fromisoformat(started_at)
        end_dt = datetime.fromisoformat(ended_at)
    except ValueError:
        return None
    try:
        elapsed = (end_dt - start_dt).total_seconds()
    except TypeError:  # one side naive, the other with an offset
        return None
    return elapsed if elapsed >= 0.0 else None


def _read_json_mapping(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _newest_cache_payload(path: Path) -> Mapping[str, Any]:
    """The ``payload`` of the newest entry of one of vibe's cache files, or ``{}`` when there is none.

    Vibe writes ``{fingerprint: {"stored_at_timestamp": <epoch>, "payload": <document>}}`` and keeps older entries for
    a while, so the newest timestamp is the current document. A missing, unreadable or differently shaped file answers
    ``{}``: a cache this program does not recognise changes nothing.
    """
    data = _read_json_mapping(path)
    best: Mapping[str, Any] = {}
    best_stamp: float | None = None
    for entry in data.values():
        if not isinstance(entry, Mapping):
            continue
        payload = entry.get("payload")
        if not isinstance(payload, Mapping):
            continue
        stamp = _as_optional_float(entry.get("stored_at_timestamp"))
        if stamp is None:
            continue
        if best_stamp is None or stamp >= best_stamp:
            best, best_stamp = payload, stamp
    return best


def catalogue_entries(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The models vibe's own catalogue offers as callable chat models, as the backend's entry documents.

    A model is usable for this program when it answers a chat completion *and* can call tools — the auditor's whole
    work is tool calls — so only those entries are taken, and the entry carries what the model list needs: the id as
    both the alias and the provider model, the context length, and ``thinking`` when the model reasons at ``high``.
    A document of another shape answers nothing at all.
    """
    models = payload.get("models")
    if not isinstance(models, list):
        return {}
    entries: dict[str, dict[str, Any]] = {}
    for model in models:
        if not isinstance(model, Mapping):
            continue
        raw_id = model.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            continue
        model_id = raw_id.strip()
        capabilities = model.get("capabilities")
        if not isinstance(capabilities, Mapping):
            continue
        if not (capabilities.get("completion_chat") and capabilities.get("function_calling")):
            continue
        entry: dict[str, Any] = {"name": model_id, "alias": model_id, "provider": "mistral"}
        context = _as_optional_positive_int(model.get("max_context_length"))
        if context is not None:
            entry["max_context_length"] = context
        parameters = model.get("parameters")
        reasoning = parameters.get("reasoning") if isinstance(parameters, Mapping) else None
        levels = [str(level).strip().lower() for level in reasoning] if isinstance(reasoning, list) else []
        if "high" in levels:
            entry["thinking"] = "high"
        entries[model_id] = entry
    return entries


def read_env_key(env_file: Path, key: str = API_KEY_ENV) -> str:
    """The value of one ``KEY=VALUE`` line of a ``.env`` file, or ``""`` when it names none.

    Vibe reads the API key from its environment or from the ``.env`` next to its own files; a quoted value and the
    ``export `` prefix are accepted the way such a file is usually written.
    """
    try:
        text = env_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        name, sep, value = line.strip().partition("=")
        if not sep or name.strip().removeprefix("export ").strip() != key:
            continue
        return value.strip().strip("'\"")
    return ""


def _classify_limit_stop(export_data: Mapping[str, Any]) -> tuple[DispatchStatus, str]:
    stop_reason_raw = export_data.get("stop_reason")
    outcome_raw = export_data.get("outcome")
    error_raw = export_data.get("error")

    stop_reason = str(stop_reason_raw).strip() if isinstance(stop_reason_raw, str) else ""
    outcome = str(outcome_raw).strip() if isinstance(outcome_raw, str) else ""
    error = str(error_raw).strip() if isinstance(error_raw, str) else ""
    combined = f"{stop_reason} {outcome} {error}".lower()

    if "time" in stop_reason.lower() or "timeout" in combined or "time_limit" in combined or "time limit" in combined:
        reason = stop_reason or outcome or "time_limit"
        return DispatchStatus.TIMEOUT, f"vibe stopped by time limit ({reason})"

    if any(tok in combined for tok in ("price", "cost", "budget")):
        limit_name = "price limit"
    elif any(tok in combined for tok in ("turn", "step")):
        limit_name = "turn limit"
    elif "token" in combined:
        limit_name = "token limit"
    else:
        limit_name = stop_reason or outcome or "unknown limit"

    detail = stop_reason or outcome or error
    if detail and detail.lower() != limit_name.lower():
        return DispatchStatus.FAILED, f"vibe stopped by {limit_name} ({detail})"
    return DispatchStatus.FAILED, f"vibe stopped by {limit_name}"


# --- the advisor (ADR 0013 §2-§3) -----------------------------------------------------------------------------------


def advisor_registration_command(executable: str | Path, name: str, mcp: McpAttachData) -> list[str]:
    """``vibe mcp add <name> --transport stdio --command <py> --arg ... --env KEY=VALUE ...`` (ADR 0013 §2).

    Vibe keeps its MCP servers in its own configuration, so the advisor is attached by registering the program's
    server once, not by a per-launch flag.
    """
    command = [str(executable), "mcp", "add", name, "--transport", "stdio", "--command", mcp.command]
    # `--arg=<value>`, not `--arg <value>`: Vibe's parser reads a separate value that starts with `-` (the `-m` of
    # `python -m agi_maestro mcp-serve`) as an option and refuses the command (verified with the installed Vibe).
    # `--env=` the same way, so a value can never be taken for an option.
    for argument in mcp.args:
        command.append(f"--arg={argument}")
    for key, value in mcp.env.items():
        command.append(f"--env={key}={value}")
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
    """``vibe <initial prompt>``: the instructions are the first message (ADR 0013 §3).

    Vibe's ``--model`` works in headless mode only (verified with the installed Vibe), so an interactive session uses
    the user's ``active_model``; ``model`` is ignored here."""
    command = [str(executable)]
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
    """``vibe -p <prompt>``, the prompt starting with the instructions (ADR 0013 §3)."""
    command = [str(executable)]
    if model:
        command += ["--model", model]
    command += ["-p", compose_initial_prompt(instructions_text, prompt)]
    return command


def parse_advisor_one_shot(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
    """One ``ask`` run as a turn: ``vibe -p`` prints its answer as plain text."""
    return plain_text_turn(stdout, stderr, returncode, cli="vibe")


class VibeBackend(Backend):
    """Backend for the Mistral Vibe CLI."""

    name = "vibe"
    # The [backends.vibe] keys of config.toml: config key -> (init keyword, type). The runaway guards are defaults
    # here, so a user can raise or lower them without editing the program.
    SETTINGS: Mapping[str, tuple[str, type]] = {
        "max_turns": ("max_turns", int),
        "max_price_usd": ("max_price_usd", float),
        "timeout_seconds": ("default_timeout_seconds", int),
    }

    def __init__(
        self,
        *,
        executable: Path | str | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        vibe_home: Path | None = None,
        model_cache_path: Path | None = None,
        default_timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        max_turns: int = DEFAULT_MAX_TURNS,
        max_price_usd: float = DEFAULT_MAX_PRICE_USD,
    ) -> None:
        self._executable = executable
        self._runner = runner or subprocess.run
        self._vibe_home = Path(vibe_home) if vibe_home is not None else None
        self._model_cache_path = Path(model_cache_path) if model_cache_path is not None else None
        self._default_timeout_seconds = max(1, int(default_timeout_seconds))
        self._max_turns = max(1, int(max_turns))
        self._max_price_usd = max(0.0, float(max_price_usd))

    @property
    def capabilities(self) -> Capabilities:
        return _CAPABILITIES

    def advisor_support(self) -> AdvisorSupport | None:
        """Vibe can be the advisor: the server is registered in its own configuration, and the instructions open the
        prompt (ADR 0013 §2)."""
        return AdvisorSupport(
            mcp_attach=McpAttach.REGISTRATION,
            instructions=InstructionsMode.INITIAL_PROMPT,
            interactive_command=advisor_interactive_command,
            one_shot_command=advisor_one_shot_command,
            parse_one_shot=parse_advisor_one_shot,
        )

    def _resolve_executable(self) -> Path | None:
        if self._executable is not None:
            raw = str(self._executable).strip()
            return Path(raw) if raw else None
        found = shutil.which("vibe")
        return Path(found) if found else None

    def _resolve_vibe_home(self) -> Path:
        return self._vibe_home if self._vibe_home is not None else paths.vibe_home()

    def _child_env(self) -> dict[str, str] | None:
        """The environment of a child ``vibe``: the inherited one plus ``VIBE_HOME`` when this backend reads a home
        the CLI would not find by itself (an injected home or ``AGI_MAESTRO_VIBE_HOME``). ``None`` inherits."""
        if self._vibe_home is None and not paths.vibe_home_overridden():
            return None
        return {**os.environ, "VIBE_HOME": str(self._resolve_vibe_home())}

    def _resolve_model_cache_path(self) -> Path:
        if self._model_cache_path is not None:
            return self._model_cache_path
        return paths.cache_dir(paths.app_home()) / MODEL_CACHE_FILENAME

    def _load_config_models(self) -> list[dict[str, Any]]:
        cfg_path = self._resolve_vibe_home() / "config.toml"
        try:
            raw = cfg_path.read_bytes()
            data = tomllib.loads(raw.decode("utf-8-sig"))
        except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
            return []
        models = data.get("models")
        if not isinstance(models, list):
            return []
        return [dict(item) for item in models if isinstance(item, Mapping)]

    def _load_cached_models(self) -> dict[str, dict[str, Any]]:
        cache_path = self._resolve_model_cache_path()
        data = _read_json_mapping(cache_path)
        if not data:
            return {}
        inner = data.get("models")
        if isinstance(inner, Mapping) and "name" not in inner:
            source = inner
        else:
            source = data
        return {
            alias: dict(entry)
            for alias, entry in source.items()
            if isinstance(alias, str) and isinstance(entry, Mapping)
        }

    def _write_model_cache(self, models_map: Mapping[str, Any]) -> None:
        if not models_map:
            return
        clean = {
            alias: dict(entry)
            for alias, entry in models_map.items()
            if isinstance(alias, str) and isinstance(entry, Mapping)
        }
        if not clean:
            return
        cache_path = self._resolve_model_cache_path()
        tmp_path: Path | None = None
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=cache_path.parent,
                prefix=".vibe-models-",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                json.dump(clean, fh, ensure_ascii=False, indent=2, sort_keys=True)
                fh.flush()
            os.replace(tmp_path, cache_path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _load_catalogue_models(self) -> dict[str, dict[str, Any]]:
        """The built-in models vibe itself cached, before this program ever ran it.

        A new installation has no cache of what vibe reported, so without this file none of the built-in models would
        be listed until the first run finished. It is the lowest of the three sources: the user's ``config.toml`` wins
        over it, and so does the cache of what this program's own runs saw vibe report.
        """
        return catalogue_entries(_newest_cache_payload(self._resolve_vibe_home() / MODEL_CATALOG_FILENAME))

    def _load_whoami(self) -> Mapping[str, Any]:
        """What vibe cached about the account: ``plan_name``, ``plan_type`` and the entitlement flag, nothing else.

        The same file shape as the catalogue, written by vibe itself. The file also carries the organisation, the
        workspace and the customer of the account; only the plan is ever read out of it, so none of those can reach a
        snapshot, a note or a log.
        """
        return _newest_cache_payload(self._resolve_vibe_home() / WHOAMI_CACHE_FILENAME)

    def _has_credentials(self) -> bool:
        """Whether vibe still holds a login: its sealed OIDC tokens, or the API key it reads from its environment.

        Vibe reads the key from ``MISTRAL_API_KEY`` (the environment, or the ``.env`` next to its own configuration),
        so both are checked. Nothing is read out of the tokens file; its presence is the fact.
        """
        home = self._resolve_vibe_home()
        try:
            if (home / OIDC_TOKENS_FILENAME).is_file():
                return True
        except OSError:  # a path that cannot be looked at holds no login this program can see
            pass
        if (os.environ.get(API_KEY_ENV) or "").strip():
            return True
        return bool(read_env_key(home / VIBE_ENV_FILENAME))

    def _all_model_entries(self) -> tuple[dict[str, dict[str, Any]], list[str]]:
        """Every alias the cached built-in list and the user's ``config.toml`` know, and the user's aliases in file order.

        The cache is what vibe itself reported (``export.json``'s ``config.models``, or an earlier run of this merge);
        the config is the user's own list, which wins on the aliases it names. Vibe's own catalogue comes before both,
        so a fresh installation lists the built-in models too. Nothing here decides which aliases are one model:
        :func:`_one_entry_per_model` does that, so the provider id of a ref the list no longer names is still known to
        :meth:`_expected_provider_id`.
        """
        merged = self._load_catalogue_models()
        merged.update(self._load_cached_models())
        user_aliases: list[str] = []
        for entry in self._load_config_models():
            alias = entry.get("alias") or entry.get("name")
            if not isinstance(alias, str):
                continue
            existing = merged.get(alias)
            if existing is not None and existing.get("name") == entry.get("name"):
                updated = dict(existing)
                for key, value in entry.items():
                    if value is not None:
                        updated[key] = value
                merged[alias] = updated
            else:
                merged[alias] = dict(entry)
            if alias not in user_aliases:
                user_aliases.append(alias)
        return merged, user_aliases

    def _merged_entries_and_notes(self) -> tuple[dict[str, dict[str, Any]], list[str]]:
        """One entry per model, and the notes of the aliases the merge left out (issue: one model, two refs)."""
        entries, user_aliases = self._all_model_entries()
        return _one_entry_per_model(entries, user_aliases)

    def _merged_model_entries(self) -> dict[str, dict[str, Any]]:
        """The aliases to list: a model the user configured is listed once, under the user's own alias."""
        return self._merged_entries_and_notes()[0]

    def _model_notes(self) -> list[str]:
        """What the merge left out, as the notes discovery stores for this backend (``agimaestro agents``)."""
        return self._merged_entries_and_notes()[1]

    def advisor_executable(self) -> Path | None:
        return self._resolve_executable()

    def advisor_registration_command(self, executable: str | Path, name: str,
                                     mcp: McpAttachData) -> list[str] | None:
        """The ``vibe mcp add`` argv of this CLI's registration (ADR 0013 §2)."""
        return _registration_argv(executable, name, mcp)

    def discover(self) -> Discovery:
        try:
            exe = self._resolve_executable()
            if exe is None:
                return Discovery(
                    backend=self.name,
                    installed=False,
                    executable=None,
                    version=None,
                    logged_in=None,
                    plan=None,
                    notes=("vibe executable not found in PATH",),
                )
            version: str | None = None
            notes: list[str] = []
            try:
                proc = self._runner(
                    [str(exe), "--version"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=VERSION_TIMEOUT_SECONDS,
                    **osplatform.no_window_kwargs(),
                )
                if proc.returncode == 0:
                    output = (proc.stdout or proc.stderr or "").strip()
                    first_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
                    if first_line:
                        version = first_line
                    else:
                        notes.append("vibe --version returned empty output")
                else:
                    notes.append(f"vibe --version exited with code {proc.returncode}")
            except subprocess.TimeoutExpired:
                notes.append("vibe --version timed out")
            except Exception as exc:
                notes.append(f"vibe --version failed: {redaction.sanitize_exception(exc)}")
            try:
                notes.extend(self._model_notes())
            except Exception:  # noqa: BLE001 - a note about the model list never fails discovery
                pass
            logged_in, plan = self._account_facts()
            return Discovery(
                backend=self.name,
                installed=True,
                executable=exe,
                version=version,
                logged_in=logged_in,
                plan=plan,
                notes=tuple(notes),
            )
        except Exception as exc:
            return Discovery(
                backend=self.name,
                installed=False,
                executable=None,
                version=None,
                logged_in=None,
                plan=None,
                notes=(f"vibe discovery failed: {redaction.sanitize_exception(exc)}",),
            )

    def _account_facts(self) -> tuple[bool | None, str | None]:
        """``(logged_in, plan)`` from vibe's own cache, and only that: the plan name, never the account's names.

        A cached account document with a plan is the plan; ``logged_in`` is ``True`` only when vibe still holds a
        login (a sealed token file or the API key it reads), so a cache left behind by a logged-out CLI is not read as
        a login. Without a cached document both stay ``None``: the CLI gives no way to tell.
        """
        try:
            whoami = self._load_whoami()
        except Exception:  # noqa: BLE001 - a cache that cannot be read knows nothing
            return None, None
        if not whoami:
            return None, None
        plan: str | None = None
        for key in ("plan_name", "plan_type"):
            value = whoami.get(key)
            if isinstance(value, str) and value.strip():
                plan = value.strip()
                break
        try:
            logged_in = True if self._has_credentials() else None
        except Exception:  # noqa: BLE001 - a credential probe that fails is "cannot tell"
            logged_in = None
        return logged_in, plan

    def list_models(self) -> list[ModelInfo]:
        try:
            # One model per provider id and thinking: the built-in alias of a model the user configured is not a
            # second model, so it is not listed and never measured twice.
            merged = self._merged_model_entries()
            result: list[ModelInfo] = []
            for alias in sorted(merged):
                if not _is_valid_alias(alias):
                    continue
                entry = merged[alias]
                provider_id = _entry_provider_id(entry)
                if provider_id is None:
                    continue
                effort = _entry_effort(entry)
                result.append(
                    ModelInfo(
                        ref=f"{self.name}:{alias}",
                        provider_model_id=provider_id,
                        family=_family_for_provider_id(provider_id),
                        line=vibe_line(provider_id),
                        effort=effort,
                        context_tokens=_as_optional_positive_int(entry.get("max_context_length")),
                        price_usd_per_mtok_in=_as_optional_float(entry.get("input_price")),
                        price_usd_per_mtok_out=_as_optional_float(entry.get("output_price")),
                        quota_pool=QUOTA_POOL,
                    )
                )
            return result
        except Exception:
            return []

    def read_quota(self) -> list[QuotaReading]:
        # No reader: the CLI reports no quota, so the dashboard says so instead of "no percentage" (ADR 0016 §2).
        return [QuotaReading.no_reader(QUOTA_POOL, source=self.name)]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        try:
            return _with_observed_identity(self._dispatch_impl(request))
        except Exception as exc:
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message=f"vibe dispatch failed: {redaction.sanitize_exception(exc)}",
            )

    def _dispatch_impl(self, request: DispatchRequest) -> DispatchResult:
        raw_ref = (request.model_ref or "").strip()
        prefix, sep, alias = raw_ref.partition(":")
        if sep != ":" or prefix != self.name:
            return DispatchResult(
                status=DispatchStatus.POLICY_DENIED,
                requested_model=request.model_ref,
                error_message=f"Model reference '{request.model_ref}' is not a vibe model (expected 'vibe:<alias>').",
            )
        if not _is_valid_alias(alias):
            return DispatchResult(
                status=DispatchStatus.POLICY_DENIED,
                requested_model=request.model_ref,
                error_message=f"Malformed vibe model alias '{alias}'.",
            )
        if not request.prompt or not request.prompt.strip():
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message="Prompt must be non-empty.",
            )

        exe = self._resolve_executable()
        if exe is None:
            return DispatchResult(
                status=DispatchStatus.UNAVAILABLE,
                requested_model=request.model_ref,
                error_message="vibe executable not found in PATH",
            )

        time_limit = (
            max(1, int(request.timeout_seconds))
            if request.timeout_seconds is not None
            else self._default_timeout_seconds
        )
        subprocess_timeout = time_limit + SUBPROCESS_TIMEOUT_GRACE_SECONDS
        workdir = Path(request.cwd).resolve()

        with tempfile.TemporaryDirectory(prefix="agi-maestro-vibe-") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            prompt_file = tmp_dir / "prompt.txt"
            output_dir = tmp_dir / "out"
            output_dir.mkdir(parents=True, exist_ok=True)
            prompt_file.write_text(_build_prompt(request.prompt, request.json_schema), encoding="utf-8")

            cmd = [
                str(exe),
                "--prompt-file",
                str(prompt_file),
                "--output",
                "json",
                "--workdir",
                str(workdir),
                "--model",
                alias,
                "--max-turns",
                str(self._max_turns),
                "--max-price",
                str(self._max_price_usd),
                "--time-limit",
                str(time_limit),
                "--output-dir",
                str(output_dir),
            ]
            # No `--trust`: it would load the repository's own `.vibe/` configuration, whose MCP servers are commands
            # Vibe starts on this machine. Without it Vibe says the folder is not trusted and ignores them
            # (ADR 0026 §2).
            if not request.read_only:
                # Headless Vibe refuses a file edit without --auto-approve. The tool list is the confinement
                # (ADR 0012 §2): only the file tools are enabled, so there is no shell, web, MCP or subagent tool.
                cmd.append("--auto-approve")
            for tool in (READ_ONLY_TOOLS if request.read_only else WRITE_TOOLS):
                cmd.extend(["--enabled-tools", tool])
            if request.resume_session_id:
                cmd.extend(["--resume", str(request.resume_session_id)])

            start_t = time.monotonic()
            try:
                proc = self._runner(
                    cmd,
                    cwd=str(workdir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=subprocess_timeout,
                    env=self._child_env(),
                    **osplatform.no_window_kwargs(),
                )
            except FileNotFoundError:
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    duration_seconds=time.monotonic() - start_t,
                    error_message=f"vibe executable not found: {exe}",
                )
            except subprocess.TimeoutExpired as exc:
                return DispatchResult(
                    status=DispatchStatus.TIMEOUT,
                    requested_model=request.model_ref,
                    duration_seconds=time.monotonic() - start_t,
                    error_message=f"vibe subprocess timed out after {subprocess_timeout}s",
                    stderr_tail=_scrub_stderr_tail(exc.stderr),
                )
            except Exception as exc:
                return DispatchResult(
                    status=DispatchStatus.FAILED,
                    requested_model=request.model_ref,
                    duration_seconds=time.monotonic() - start_t,
                    error_message=f"vibe subprocess failed: {redaction.sanitize_exception(exc)}",
                )

            wall_duration = time.monotonic() - start_t
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            stderr_tail = _scrub_stderr_tail(stderr)

            export_data = _read_json_mapping(output_dir / "export.json")
            export_config = export_data.get("config") if isinstance(export_data.get("config"), Mapping) else {}
            export_models = export_config.get("models") if isinstance(export_config.get("models"), Mapping) else {}
            if export_models:
                self._write_model_cache(export_models)

            journal_dir = export_data.get("journal_dir")
            if isinstance(journal_dir, str) and journal_dir.strip() and not Path(journal_dir).is_absolute():
                meta_path = output_dir / journal_dir / "meta.json"
            else:
                meta_path = output_dir / "session" / "meta.json"
            meta_data = _read_json_mapping(meta_path)
            if not meta_data and meta_path != output_dir / "session" / "meta.json":
                meta_data = _read_json_mapping(output_dir / "session" / "meta.json")

        return self._build_result(
            request=request,
            alias=alias,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            stderr_tail=stderr_tail,
            wall_duration=wall_duration,
            export_data=export_data,
            export_models=export_models,
            meta_data=meta_data,
        )

    def _expected_provider_id(self, alias: str, export_models: Mapping[str, Any]) -> str | None:
        """The provider model an alias dispatches to; an alias the list no longer shows still names its model.

        The merge that lists one entry per model leaves the built-in alias of a configured model out, so an older
        routing table may still name it. Its provider id has to stay known: the ref dispatches the same model, and a
        check against nothing would drop the attestation to ``REQUESTED_ONLY`` for a run that was not substituted.
        """
        entry = export_models.get(alias)
        if isinstance(entry, Mapping):
            name = entry.get("name")
            if isinstance(name, str) and name.strip():
                return name.strip()
        entries, _user_aliases = self._all_model_entries()
        cached_entry = entries.get(alias)
        if isinstance(cached_entry, Mapping):
            return _entry_provider_id(cached_entry)
        return None

    def _build_result(
        self,
        *,
        request: DispatchRequest,
        alias: str,
        returncode: int,
        stdout: str,
        stderr: str,
        stderr_tail: str,
        wall_duration: float,
        export_data: Mapping[str, Any],
        export_models: Mapping[str, Any],
        meta_data: Mapping[str, Any],
    ) -> DispatchResult:
        usage = export_data.get("usage") if isinstance(export_data.get("usage"), Mapping) else {}
        input_tokens = _as_int(usage.get("input_tokens"))
        output_tokens = _as_int(usage.get("output_tokens"))
        thinking_tokens = _as_int(usage.get("thinking_tokens") or usage.get("reasoning_tokens"))
        cached_input_tokens = _as_int(usage.get("cached_input_tokens"))

        cost_usd = _as_optional_float(export_data.get("cost_usd"))
        iso_duration = _parse_iso_duration(export_data.get("started_at"), export_data.get("ended_at"))
        duration_seconds = iso_duration if iso_duration is not None else wall_duration

        raw_session_id = export_data.get("session_id") or meta_data.get("session_id")
        session_id = str(raw_session_id) if isinstance(raw_session_id, str) and raw_session_id else None

        meta_config = meta_data.get("config") if isinstance(meta_data.get("config"), Mapping) else {}
        raw_observed = meta_config.get("model_name")
        observed_model = raw_observed.strip() if isinstance(raw_observed, str) and raw_observed.strip() else None

        outcome = export_data.get("outcome") if isinstance(export_data.get("outcome"), str) else None
        stop_reason = export_data.get("stop_reason") if isinstance(export_data.get("stop_reason"), str) else None
        steps = export_data.get("steps")
        details: dict[str, Any] = {
            "outcome": outcome,
            "stop_reason": stop_reason,
            "steps": steps,
            "cached_input_tokens": cached_input_tokens,
        }

        answer_text = _extract_answer_text(stdout)
        expected_provider = self._expected_provider_id(alias, export_models)

        sub_match = _SUBSTITUTION_RE.search(stderr)
        meta_mismatch = (
            observed_model is not None
            and expected_provider is not None
            and observed_model.lower() != expected_provider.lower()
        )
        if sub_match or meta_mismatch:
            actual = observed_model or (sub_match.group("actual") if sub_match else None)
            if sub_match:
                err_msg = f"vibe substituted model: {sub_match.group(0)}"
            else:
                err_msg = (
                    f"vibe model mismatch for alias '{alias}': "
                    f"expected '{expected_provider}', observed '{observed_model}'"
                )
            return DispatchResult(
                status=DispatchStatus.MODEL_SUBSTITUTED,
                requested_model=request.model_ref,
                observed_model=actual,
                attestation=AttestationLevel.REQUESTED_ONLY,
                text=answer_text,
                structured_output=None,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                cost_usd=cost_usd,
                duration_seconds=duration_seconds,
                session_id=session_id,
                exit_code=returncode,
                error_message=err_msg,
                stderr_tail=stderr_tail,
                details=details,
            )

        attestation = (
            AttestationLevel.CLI_STREAM
            if (
                observed_model is not None
                and expected_provider is not None
                and observed_model.lower() == expected_provider.lower()
            )
            else AttestationLevel.REQUESTED_ONLY
        )

        if returncode == 3 or (returncode == 0 and outcome not in (None, "finished") and stop_reason):
            limit_status, limit_msg = _classify_limit_stop(export_data)
            return DispatchResult(
                status=limit_status,
                requested_model=request.model_ref,
                observed_model=observed_model,
                attestation=attestation,
                text=answer_text,
                structured_output=None,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                cost_usd=cost_usd,
                duration_seconds=duration_seconds,
                session_id=session_id,
                exit_code=returncode,
                error_message=limit_msg,
                stderr_tail=stderr_tail,
                details=details,
            )

        if returncode == 0 and outcome == "finished" and not answer_text.strip():
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                observed_model=observed_model,
                attestation=attestation,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                cost_usd=cost_usd,
                duration_seconds=duration_seconds,
                session_id=session_id,
                exit_code=returncode,
                error_message="vibe finished without an answer (no assistant message in its output)",
                stderr_tail=stderr_tail,
                details=details,
            )

        if returncode == 0 and outcome == "finished":
            structured = _extract_json_output(answer_text) if request.json_schema is not None else None
            return DispatchResult(
                status=DispatchStatus.OK,
                requested_model=request.model_ref,
                observed_model=observed_model,
                attestation=attestation,
                text=answer_text,
                structured_output=structured,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                thinking_tokens=thinking_tokens,
                cost_usd=cost_usd,
                duration_seconds=duration_seconds,
                session_id=session_id,
                exit_code=returncode,
                error_message="",
                stderr_tail=stderr_tail,
                details=details,
            )

        export_error = str(export_data.get("error") or "")
        diagnostic_text = f"{_strip_harmless_stderr(stderr)}\n{export_error}"
        if _AUTH_ERROR_RE.search(diagnostic_text):
            status = DispatchStatus.AUTH_REQUIRED
            error_message = "vibe authentication required (check Mistral API key)"
        elif _QUOTA_ERROR_RE.search(diagnostic_text):
            status = DispatchStatus.QUOTA_EXHAUSTED
            error_message = "vibe rate limit or quota exhausted"
        else:
            status = DispatchStatus.FAILED
            if export_error:
                error_message = f"vibe failed (exit {returncode}): {redaction.redact_text(export_error)}"
            elif returncode == 0:
                error_message = f"vibe exited 0 with non-finished outcome ({outcome!r})"
            else:
                error_message = f"vibe exited with code {returncode}"

        return DispatchResult(
            status=status,
            requested_model=request.model_ref,
            observed_model=observed_model,
            attestation=attestation,
            text=answer_text,
            structured_output=None,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            thinking_tokens=thinking_tokens,
            cost_usd=cost_usd,
            duration_seconds=duration_seconds,
            session_id=session_id,
            exit_code=returncode,
            error_message=error_message,
            stderr_tail=stderr_tail,
            details=details,
        )
