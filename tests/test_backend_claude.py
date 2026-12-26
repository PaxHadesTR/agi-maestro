"""The `claude` backend: read-only and write dispatch (ADR 0012 §2, ADR 0023 §1-§2).

The CLI has no model list command, so the aliases are offered and the exact model id is attested from the stream. A
write run gets the file tools only (no shell, no web, no subagents, no MCP) and ``--add-dir`` limited to the worktree;
a read-only run gets the file tools that only read, and the same no-shell/no-web/no-MCP rule. Every external effect is
injected: no test starts the real CLI.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import discovery as discovery_module
from agi_maestro.backends.base import (
    AttestationLevel,
    DispatchRequest,
    DispatchStatus,
    Eligibility,
    ModelInfo,
    WriteMode,
)
from agi_maestro.backends.claude import (
    ADVISOR_NOTE,
    ALLOWED_TOOLS,
    AUTH_STATUS_TIMEOUT_SECONDS,
    DISALLOWED_TOOLS,
    MODEL_ALIASES,
    READ_ONLY_ALLOWED_TOOLS,
    READ_ONLY_DISALLOWED_TOOLS,
    ClaudeBackend,
    alias_of_model_id,
    init_model_of_line,
    model_id_command,
    parse_auth_status,
    parse_stream,
    quota_windows,
    read_only_command,
    stream_quota,
    write_command,
)
from agi_maestro.backends.registry import backend_by_name, default_backends
from agi_maestro.db import initialize
from agi_maestro.dispatcher import Attempt, Candidate, Dispatcher, DispatchTask
from agi_maestro.model_policy import TaskType

OPUS_ID = "claude-opus-4-5-20251101"
SONNET_ID = "claude-sonnet-4-5-20250929"
REPAIR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"files_changed": {"type": "array", "items": {"type": "string"}}},
    "required": ["files_changed"],
}


def _proc(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["claude"], returncode, stdout, stderr)


def _stream(
    model: str = OPUS_ID,
    *,
    result: str = "done",
    cost: float = 0.25,
    is_error: bool = False,
    subtype: str = "success",
    usage: dict[str, Any] | None = None,
) -> str:
    """One stream-json run: the init event that attests the model, then the result event."""
    events = [
        {"type": "system", "subtype": "init", "model": model, "session_id": "sess-1"},
        {"type": "assistant", "message": {"content": []}},
        {
            "type": "result",
            "subtype": subtype,
            "is_error": is_error,
            "result": result,
            "total_cost_usd": cost,
            "usage": usage if usage is not None else {"input_tokens": 12, "output_tokens": 34},
            "session_id": "sess-1",
        },
    ]
    return "\n".join(json.dumps(event) for event in events) + "\n"


class RecordingRunner:
    """A subprocess runner that records every call and answers with one scripted process."""

    def __init__(self, proc: subprocess.CompletedProcess[str]) -> None:
        self.proc = proc
        self.calls: list[dict[str, Any]] = []

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append({"cmd": cmd, **kwargs})
        return self.proc


def _backend(runner: Any, *, executable: str = "/usr/bin/claude") -> ClaudeBackend:
    return ClaudeBackend(executable=executable, runner=runner)


def _write_request(**kwargs: Any) -> DispatchRequest:
    values: dict[str, Any] = {
        "prompt": "fix the finding",
        "model_ref": "claude:opus",
        "cwd": Path("/tmp/worktree"),
        "read_only": False,
        "timeout_seconds": 120,
    }
    values.update(kwargs)
    return DispatchRequest(**values)


# --- capabilities, models and discovery -----------------------------------------------------------------

def test_capabilities_are_read_only_and_write_and_attested_at_the_cli_stream() -> None:
    capabilities = ClaudeBackend(which=lambda name: None).capabilities
    assert capabilities.write_mode is WriteMode.FILE_TOOLS
    assert capabilities.attestation is AttestationLevel.CLI_STREAM
    assert capabilities.read_only_mode is True  # a probe and a gate run are read-only dispatches
    assert capabilities.read_only_search is True  # Grep and Glob are read-only search tools
    assert capabilities.native_schema_output is False
    assert capabilities.reports_cost is True


def test_list_models_offers_the_three_aliases() -> None:
    models = ClaudeBackend(which=lambda name: None).list_models()
    assert [model.ref for model in models] == ["claude:opus", "claude:sonnet", "claude:haiku"]
    assert {model.family for model in models} == {"claude"}
    assert [model.line for model in models] == list(MODEL_ALIASES)


def test_discover_reports_a_missing_cli_without_raising() -> None:
    discovery = ClaudeBackend(which=lambda name: None).discover()
    assert discovery.backend == "claude" and discovery.installed is False
    assert ADVISOR_NOTE in discovery.notes
    assert discovery.logged_in is None and discovery.plan is None


def test_discover_reads_the_version_and_never_raises() -> None:
    calls: list[list[str]] = []

    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return _proc(0, "2.1.0 (Claude Code)\n")

    discovery = ClaudeBackend(which=lambda name: "/usr/bin/claude", runner=runner).discover()
    assert discovery.installed is True and discovery.version == "2.1.0 (Claude Code)"
    assert discovery.executable == Path("/usr/bin/claude")
    assert calls[0] == [str(Path("/usr/bin/claude")), "--version"]
    assert ADVISOR_NOTE in discovery.notes

    def failing(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise OSError("no such file")

    broken = ClaudeBackend(which=lambda name: "/usr/bin/claude", runner=failing).discover()
    assert broken.installed is True and broken.version is None
    assert any("failed" in note for note in broken.notes)


def test_the_registry_knows_every_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    # Constructing backends starts no CLI; only the guard that keeps the suite away from real CLIs is lifted here.
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    assert [backend.name for backend in default_backends()] == ["agy", "vibe", "codex", "ollama", "claude"]
    assert backend_by_name("claude").name == "claude"
    assert backend_by_name("CLAUDE").name == "claude"
    assert backend_by_name("nobody") is None


def test_the_registry_yields_no_backend_while_the_tests_run() -> None:
    assert default_backends() == []
    assert backend_by_name("vibe") is None


# --- the write command line -----------------------------------------------------------------------------

def test_the_write_command_line_is_exactly_the_file_tools_only_one(tmp_path: Path) -> None:
    command = write_command("/usr/bin/claude", prompt="fix it", alias="opus", cwd=tmp_path)

    assert command == [
        "/usr/bin/claude",
        "-p",
        "fix it",
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        "opus",
        "--permission-mode",
        "acceptEdits",
        "--allowedTools",
        "Read",
        "Edit",
        "Write",
        "Glob",
        "Grep",
        "--disallowedTools",
        "Bash",
        "WebFetch",
        "WebSearch",
        "Task",
        "NotebookEdit",
        "--add-dir",
        str(tmp_path),
        "--setting-sources", "user",  # a repository's own hooks never run (ADR 0026 §2)
        "--strict-mcp-config",
        "--no-session-persistence",
    ]


def test_the_allowed_tools_are_the_file_tools_and_never_a_shell(tmp_path: Path) -> None:
    command = write_command("/usr/bin/claude", prompt="fix it", alias="opus", cwd=tmp_path)
    allowed = command[command.index("--allowedTools") + 1:command.index("--disallowedTools")]
    disallowed = command[command.index("--disallowedTools") + 1:command.index("--add-dir")]

    assert allowed == list(ALLOWED_TOOLS)
    assert "Bash" not in allowed and "Task" not in allowed and "WebFetch" not in allowed
    assert disallowed == list(DISALLOWED_TOOLS)
    assert {"Bash", "WebFetch", "WebSearch", "Task", "NotebookEdit"} == set(disallowed)
    # The worktree is the only directory the run may touch, and no MCP server is loaded.
    assert command[command.index("--add-dir") + 1] == str(tmp_path)
    assert "--strict-mcp-config" in command and "--mcp-config" not in command


# --- one write dispatch ---------------------------------------------------------------------------------

def test_a_write_dispatch_runs_the_cli_in_the_worktree_and_attests_the_stream(tmp_path: Path) -> None:
    runner = RecordingRunner(_proc(0, _stream()))
    result = _backend(runner).dispatch(_write_request(cwd=tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.observed_model == OPUS_ID
    assert result.observed_family == "claude"
    assert result.observed_line == "opus"  # the alias the stream's model id belongs to
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert result.text == "done"
    assert result.cost_usd == 0.25
    assert (result.input_tokens, result.output_tokens) == (12, 34)
    assert result.session_id == "sess-1"
    assert result.exit_code == 0

    call = runner.calls[0]
    assert call["cwd"] == str(tmp_path.resolve())
    assert call["cmd"] == write_command(
        str(Path("/usr/bin/claude")), prompt="fix the finding", alias="opus", cwd=tmp_path.resolve()
    )
    assert call["timeout"] == 120 + 60  # the request's timeout plus the grace


def test_a_read_only_dispatch_runs_the_read_only_command_line(tmp_path: Path) -> None:
    """ADR 0023 §2: a read-only request runs the file tools that only read, in the request's own directory."""
    runner = RecordingRunner(_proc(0, _stream()))
    result = _backend(runner).dispatch(_write_request(cwd=tmp_path, read_only=True))

    assert result.status is DispatchStatus.OK
    assert result.observed_model == OPUS_ID
    assert result.observed_line == "opus"
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert result.text == "done"
    call = runner.calls[0]
    assert call["cwd"] == str(tmp_path.resolve())
    assert call["cmd"] == read_only_command(
        str(Path("/usr/bin/claude")), prompt="fix the finding", alias="opus", cwd=tmp_path.resolve()
    )
    assert call["cmd"][call["cmd"].index("--permission-mode") + 1] == "default"
    assert "acceptEdits" not in call["cmd"]  # nothing is pre-approved for editing


def test_an_unknown_alias_or_another_backend_is_refused(tmp_path: Path) -> None:
    runner = RecordingRunner(_proc(0, _stream()))
    backend = _backend(runner)

    assert backend.dispatch(_write_request(cwd=tmp_path, model_ref="claude:gpt-5")).status is (
        DispatchStatus.POLICY_DENIED
    )
    assert backend.dispatch(_write_request(cwd=tmp_path, model_ref="agy:gemini-4-neon-high")).status is (
        DispatchStatus.POLICY_DENIED
    )
    assert runner.calls == []


def test_an_empty_prompt_is_a_failure(tmp_path: Path) -> None:
    runner = RecordingRunner(_proc(0, _stream()))
    result = _backend(runner).dispatch(_write_request(cwd=tmp_path, prompt="   "))
    assert result.status is DispatchStatus.FAILED
    assert runner.calls == []


def test_a_missing_executable_is_unavailable(tmp_path: Path) -> None:
    result = ClaudeBackend(which=lambda name: None).dispatch(_write_request(cwd=tmp_path))
    assert result.status is DispatchStatus.UNAVAILABLE


def test_a_timeout_is_reported_as_a_timeout(tmp_path: Path) -> None:
    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout") or 1)

    result = _backend(runner).dispatch(_write_request(cwd=tmp_path, timeout_seconds=5))
    assert result.status is DispatchStatus.TIMEOUT
    assert "timed out" in result.error_message


# --- the stream -----------------------------------------------------------------------------------------

def test_a_stream_that_names_another_alias_is_a_substitution(tmp_path: Path) -> None:
    runner = RecordingRunner(_proc(0, _stream(SONNET_ID)))
    result = _backend(runner).dispatch(_write_request(cwd=tmp_path))

    assert result.status is DispatchStatus.MODEL_SUBSTITUTED
    assert result.observed_model == SONNET_ID
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_line == ""
    assert "substituted" in result.error_message


def test_a_stream_without_an_init_model_is_not_attested(tmp_path: Path) -> None:
    stdout = json.dumps({"type": "result", "subtype": "success", "result": "done", "total_cost_usd": 0.1})
    result = _backend(RecordingRunner(_proc(0, stdout))).dispatch(_write_request(cwd=tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_line == ""
    assert result.observed_model is None


def test_a_stream_without_a_result_event_is_a_failure(tmp_path: Path) -> None:
    stdout = json.dumps({"type": "system", "subtype": "init", "model": OPUS_ID})
    result = _backend(RecordingRunner(_proc(0, stdout))).dispatch(_write_request(cwd=tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert "no result event" in result.error_message


@pytest.mark.parametrize(
    ("message", "status"),
    [
        ("Invalid API key - please run /login", DispatchStatus.AUTH_REQUIRED),
        ("OAuth token has expired", DispatchStatus.AUTH_REQUIRED),
        ("Claude AI usage limit reached", DispatchStatus.QUOTA_EXHAUSTED),
        ("429 Too Many Requests", DispatchStatus.QUOTA_EXHAUSTED),
        ("the model refused the task", DispatchStatus.FAILED),
    ],
)
def test_an_error_result_maps_auth_and_usage_limits(
    tmp_path: Path, message: str, status: DispatchStatus
) -> None:
    stdout = _stream(result=message, is_error=True, subtype="error_during_execution")
    result = _backend(RecordingRunner(_proc(1, stdout))).dispatch(_write_request(cwd=tmp_path))

    assert result.status is status
    assert message in result.error_message


def test_a_non_zero_exit_without_a_result_event_is_classified_from_stderr(tmp_path: Path) -> None:
    result = _backend(RecordingRunner(_proc(1, "", "Error: Invalid API key"))).dispatch(
        _write_request(cwd=tmp_path)
    )
    assert result.status is DispatchStatus.AUTH_REQUIRED
    assert "Invalid API key" in result.stderr_tail


def test_a_stream_without_a_result_event_is_classified_from_the_raw_stdout(tmp_path: Path) -> None:
    """The CLI prints its auth message on stdout, sometimes with no result event at all."""
    result = _backend(RecordingRunner(_proc(1, "Invalid API key - please run /login\n"))).dispatch(
        _write_request(cwd=tmp_path)
    )
    assert result.status is DispatchStatus.AUTH_REQUIRED
    assert "no result event" in result.error_message


def test_a_result_event_not_flagged_is_error_is_classified_from_the_raw_stdout(tmp_path: Path) -> None:
    """A usage-limit message the CLI did not flag ``is_error`` still maps to QUOTA_EXHAUSTED."""
    stdout = _stream(result="Claude AI usage limit reached", is_error=False, subtype="error_during_execution")
    result = _backend(RecordingRunner(_proc(0, stdout))).dispatch(_write_request(cwd=tmp_path))
    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.error_message == "Claude AI usage limit reached"


def test_parse_stream_ignores_anything_that_is_not_a_json_object() -> None:
    stdout = (
        "noise\n"
        '{"type": "system", "subtype": "init", "model": "claude-opus-4-5"}\n'
        "[1, 2]\n"
        '{"type": "result"}\n'
    )
    assert [event["type"] for event in parse_stream(stdout)] == ["system", "result"]
    assert parse_stream("") == []


def test_alias_of_model_id_maps_the_stream_id_back_to_the_alias() -> None:
    assert alias_of_model_id(OPUS_ID) == "opus"
    assert alias_of_model_id("claude-3-5-haiku-20241022") == "haiku"
    assert alias_of_model_id(SONNET_ID) == "sonnet"
    assert alias_of_model_id("") == ""
    assert alias_of_model_id("some-other-model") == ""


# --- through the dispatcher ------------------------------------------------------------------------------

def test_the_dispatcher_accepts_a_schema_answer_parsed_from_the_result_text(tmp_path: Path) -> None:
    """The CLI has no native schema output: the dispatcher validates the JSON object parsed from the result text."""
    answer = {"files_changed": ["calculator.py"]}
    runner = RecordingRunner(_proc(0, _stream(result=json.dumps(answer))))
    task = DispatchTask(
        task_type=TaskType.REPAIR,
        prompt="fix the finding",
        cwd=tmp_path,
        timeout_seconds=120,
        json_schema=REPAIR_SCHEMA,
        read_only=False,
        allow_escalation=True,
    )
    candidate = Candidate(
        ref="claude:opus",
        info=ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
        eligibility=Eligibility.ESCALATION,
    )

    outcome = Dispatcher({"claude": _backend(runner)}).dispatch(task, [candidate])

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert outcome.result is not None and outcome.result.structured_output == answer
    assert len(runner.calls) == 1  # the first answer validated: no schema retry


def test_the_read_only_command_line_is_exactly_the_reading_tools_only_one(tmp_path: Path) -> None:
    """The exact argv of a read-only run: the reading tools, nothing that writes or reaches the network."""
    command = read_only_command("/usr/bin/claude", prompt="audit it", alias="opus", cwd=tmp_path)

    assert command == [
        "/usr/bin/claude",
        "-p",
        "audit it",
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        "opus",
        "--permission-mode",
        "default",
        "--allowedTools",
        "Read",
        "Grep",
        "Glob",
        "--disallowedTools",
        "Edit",
        "Write",
        "NotebookEdit",
        "Bash",
        "WebFetch",
        "WebSearch",
        "Task",
        "mcp__agi-maestro",
        "--add-dir",
        str(tmp_path),
        "--setting-sources", "user",  # a repository's own hooks never run (ADR 0026 §2)
        "--strict-mcp-config",
        "--no-session-persistence",
    ]


def test_the_read_only_run_never_allows_a_write_shell_web_or_mcp_tool(tmp_path: Path) -> None:
    command = read_only_command("/usr/bin/claude", prompt="audit it", alias="opus", cwd=tmp_path)
    allowed = command[command.index("--allowedTools") + 1:command.index("--disallowedTools")]
    disallowed = command[command.index("--disallowedTools") + 1:command.index("--add-dir")]

    assert allowed == ["Read", "Grep", "Glob"] == list(READ_ONLY_ALLOWED_TOOLS)
    assert disallowed == list(READ_ONLY_DISALLOWED_TOOLS)
    for tool in ("Edit", "Write", "NotebookEdit", "Bash", "WebFetch", "WebSearch", "Task", "mcp__agi-maestro"):
        assert tool not in allowed, f"{tool} must never be allowed read-only"
        assert tool in disallowed
    assert not [tool for tool in allowed if tool.startswith("mcp__")]  # no MCP tool is ever allowed
    # The request's directory is the only one the run may read, and no MCP server is loaded.
    assert command[command.index("--add-dir") + 1] == str(tmp_path)
    assert "--strict-mcp-config" in command and "--mcp-config" not in command
    # The write mode keeps its own tool set: the two commands are built separately, never one from the other.
    write = write_command("/usr/bin/claude", prompt="audit it", alias="opus", cwd=tmp_path)
    assert set(READ_ONLY_ALLOWED_TOOLS) < set(ALLOWED_TOOLS)
    assert write[write.index("--permission-mode") + 1] == "acceptEdits"


def test_a_read_only_dispatch_parses_the_schema_answer_from_the_result_text(tmp_path: Path) -> None:
    """The read-only run has no native schema output either: the object is parsed from the result text."""
    answer = {"findings": [{"title": "eval on user input"}]}
    schema = {"type": "object", "properties": {"findings": {"type": "array"}}, "required": ["findings"]}
    runner = RecordingRunner(_proc(0, _stream(result=json.dumps(answer))))
    result = _backend(runner).dispatch(
        _write_request(cwd=tmp_path, read_only=True, json_schema=schema)
    )

    assert result.status is DispatchStatus.OK
    assert result.structured_output == answer
    assert result.details["read_only"] is True
    assert runner.calls[0]["cmd"] == read_only_command(
        str(Path("/usr/bin/claude")), prompt="fix the finding", alias="opus", cwd=tmp_path.resolve()
    )


def test_a_read_only_run_attests_the_model_from_the_stream_and_reports_a_substitution(tmp_path: Path) -> None:
    attested = _backend(RecordingRunner(_proc(0, _stream(OPUS_ID)))).dispatch(
        _write_request(cwd=tmp_path, read_only=True)
    )
    assert (attested.observed_model, attested.observed_line) == (OPUS_ID, "opus")
    assert attested.attestation is AttestationLevel.CLI_STREAM

    substituted = _backend(RecordingRunner(_proc(0, _stream(SONNET_ID)))).dispatch(
        _write_request(cwd=tmp_path, read_only=True)
    )
    assert substituted.status is DispatchStatus.MODEL_SUBSTITUTED
    assert substituted.attestation is AttestationLevel.REQUESTED_ONLY


# --- the facts the CLI gives away for free -------------------------------------------------------------------
#
# `claude auth status` answers the login and the plan in one JSON document, the first stream line names the exact model
# of an alias, and every run's stream reports the pool's windows. None of them needs a model call, and none of them may
# store the account's e-mail, its organisation or any other field the CLI also prints.

AUTH_STATUS = json.dumps(
    {
        "loggedIn": True,
        "authMethod": "claude.ai",
        "subscriptionType": "pro",
        "planTier": "max",
        "email": "owner@example.com",
        "orgName": "Example Organisation",
        "orgId": "org-123",
        "accountId": "acc-9",
    }
)
RATE_LIMIT_EVENT: dict[str, Any] = {
    "type": "rate_limit_event",
    "rate_limit_info": {
        "status": "allowed",
        "unifiedWindows": {
            "five_hour": {"utilization": 0.58, "resetsAt": 1798146600, "status": "allowed"},
            "seven_day": {"utilization": 0.583, "resetsAt": 1798538400, "status": "allowed"},
        },
    },
}


def _stream_with_quota(*, model: str = OPUS_ID) -> str:
    """One stream-json run as the CLI really prints it: init, the rate limit event, the result."""
    events = [
        {"type": "system", "subtype": "init", "model": model, "session_id": "sess-1"},
        RATE_LIMIT_EVENT,
        {"type": "result", "subtype": "success", "is_error": False, "result": "done", "total_cost_usd": 0.1,
         "usage": {"input_tokens": 12, "output_tokens": 34}, "session_id": "sess-1"},
    ]
    return "\n".join(json.dumps(event) for event in events) + "\n"


def test_discover_reads_the_login_state_and_the_plan_from_auth_status() -> None:
    calls: list[list[str]] = []
    seen: list[dict[str, Any]] = []

    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        seen.append(kwargs)
        if cmd[1:] == ["--version"]:
            return _proc(0, "2.1.0 (Claude Code)\n")
        assert cmd[1:] == ["auth", "status"]
        return _proc(0, AUTH_STATUS)

    result = ClaudeBackend(which=lambda name: "/usr/bin/claude", runner=runner).discover()

    assert result.installed is True and result.version == "2.1.0 (Claude Code)"
    assert result.logged_in is True
    assert result.plan == "pro"  # subscriptionType first, planTier only when it is missing
    assert result.notes == (ADVISOR_NOTE,)  # nothing about the account reached a note
    assert calls[0] == [str(Path("/usr/bin/claude")), "--version"]
    assert calls[1] == [str(Path("/usr/bin/claude")), "auth", "status"]
    # The login read runs exactly as the version read does: same captured output, timeout and no-window arguments.
    assert seen[1] == seen[0]
    assert seen[0]["timeout"] == AUTH_STATUS_TIMEOUT_SECONDS

    # Nothing the CLI told about the account is in what discovery answers, or in what a snapshot stores of it.
    assert "owner@example.com" not in repr(result)
    assert "Example Organisation" not in repr(result)
    snapshot = discovery_module.Snapshot(
        taken_at="2026-12-24T10:00:00.000000Z",
        host=discovery_module.HostFacts(os="linux", cpu_count=1, memory_bytes=1, gpus=[], data_dir="/home/x"),
        discoveries=[result],
        capabilities={},
    )
    stored = json.dumps(discovery_module.snapshot_to_dict(snapshot))
    assert "owner@example.com" not in stored and "Example Organisation" not in stored
    assert json.loads(stored)["backends"][0]["plan"] == "pro"


def test_the_plan_falls_back_to_the_plan_tier_and_an_answer_without_it_is_unknown() -> None:
    assert parse_auth_status(json.dumps({"loggedIn": True, "planTier": "max"})) == (True, "max")
    assert parse_auth_status(json.dumps({"loggedIn": True, "subscriptionType": "pro", "planTier": "max"})) == (
        True, "pro",
    )
    assert parse_auth_status(json.dumps({"loggedIn": False, "subscriptionType": "free"})) == (False, "free")
    assert parse_auth_status(json.dumps({"authMethod": "claude.ai"})) == (None, None)
    assert parse_auth_status(json.dumps(["not", "an", "object"])) == (None, None)


@pytest.mark.parametrize("answer", [
    _proc(1, "", "error: unknown command 'auth'"),  # a CLI too old to know the command
    _proc(0, "Auth status: logged in as the owner\n"),  # not JSON
    _proc(0, "{}"),  # JSON, but the two keys the program reads are missing
])
def test_an_auth_status_the_program_cannot_read_leaves_both_unknown_without_alarming_notes(
        answer: subprocess.CompletedProcess[str]) -> None:
    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return _proc(0, "2.1.0\n") if cmd[1:] == ["--version"] else answer

    result = ClaudeBackend(which=lambda name: "/usr/bin/claude", runner=runner).discover()
    assert result.installed is True
    assert result.logged_in is None and result.plan is None
    assert result.notes == (ADVISOR_NOTE,)


def test_a_hung_auth_status_is_unknown_rather_than_an_error() -> None:
    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:] == ["--version"]:
            return _proc(0, "2.1.0\n")
        raise subprocess.TimeoutExpired(cmd, AUTH_STATUS_TIMEOUT_SECONDS)

    result = ClaudeBackend(which=lambda name: "/usr/bin/claude", runner=runner).discover()
    assert (result.logged_in, result.plan) == (None, None)
    assert result.notes == (ADVISOR_NOTE,)


def test_only_a_backend_whose_refs_are_aliases_says_so() -> None:
    assert ClaudeBackend.alias_refs is True
    assert backend_by_name("vibe") is None  # the registry yields none while the tests run
    from agi_maestro.backends.vibe import VibeBackend

    assert VibeBackend.alias_refs is False


class FakeStreamProcess:
    """A process object whose stdout is a scripted line iterator, recording its kill and its reaping."""

    def __init__(self, lines: list[str], *, delay: float = 0.0) -> None:
        self._lines = list(lines)
        self._delay = delay
        self.stdout = self._reader()
        self.stderr = None
        self.stdin = None
        self.pid = 4242
        self.reaped = False

    def _reader(self):
        for line in self._lines:
            if self._delay:
                time.sleep(self._delay)
            yield line

    def wait(self, timeout: float | None = None) -> int:
        self.reaped = True
        return 0

    def kill(self) -> None:
        self.reaped = True


def _init_line(model: str) -> str:
    return json.dumps({"type": "system", "subtype": "init", "model": model, "session_id": "s"}) + "\n"


def test_the_exact_model_id_behind_each_alias_is_read_from_the_first_line_and_the_run_is_killed() -> None:
    ids = {"opus": "claude-opus-5-6", "sonnet": "claude-sonnet-5-1", "haiku": "claude-haiku-5-0"}
    opened: list[dict[str, Any]] = []
    killed: list[Any] = []

    def popen(cmd: list[str], **kwargs: Any) -> FakeStreamProcess:
        alias = cmd[cmd.index("--model") + 1]
        proc = FakeStreamProcess([_init_line(ids[alias]),
                                  json.dumps({"type": "result", "result": "never read"}) + "\n"])
        opened.append({"cmd": cmd, "kwargs": kwargs, "proc": proc})
        return proc

    backend = ClaudeBackend(executable="/usr/bin/claude", popen=popen, killer=killed.append)
    resolved = backend.resolve_model_ids(["claude:opus", "claude:sonnet", "claude:haiku"])

    assert resolved == {
        "claude:opus": "claude-opus-5-6",
        "claude:sonnet": "claude-sonnet-5-1",
        "claude:haiku": "claude-haiku-5-0",
    }
    # One alias after another, each with the command line that prints its id and asks for no tool at all.
    assert [call["cmd"] for call in opened] == [model_id_command(Path("/usr/bin/claude"), alias)
                                                for alias in MODEL_ALIASES]
    assert killed == [call["proc"] for call in opened]
    assert all(call["proc"].reaped for call in opened)


def test_an_alias_whose_id_does_not_belong_is_left_out() -> None:
    def popen(cmd: list[str], **kwargs: Any) -> FakeStreamProcess:
        return FakeStreamProcess([_init_line(OPUS_ID)])  # every alias answers an opus id

    backend = ClaudeBackend(executable="/usr/bin/claude", popen=popen, killer=lambda proc: None)
    assert backend.resolve_model_ids(["claude:opus", "claude:sonnet"]) == {"claude:opus": OPUS_ID}


def test_a_run_that_prints_no_init_line_is_abandoned_at_the_deadline() -> None:
    proc = FakeStreamProcess([_init_line(OPUS_ID)], delay=0.4)
    killed: list[Any] = []
    backend = ClaudeBackend(executable="/usr/bin/claude", popen=lambda *args, **kwargs: proc,
                            killer=killed.append)

    started = time.monotonic()
    assert backend.resolve_model_ids(["claude:opus"], timeout_seconds=0.05) == {}
    assert time.monotonic() - started < 0.3
    assert killed == [proc]


def test_a_ref_that_is_not_one_of_this_backend_s_aliases_asks_the_cli_nothing() -> None:
    def popen(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("no CLI is started for a ref that is not an alias")

    backend = ClaudeBackend(executable="/usr/bin/claude", popen=popen, killer=lambda proc: None)
    assert backend.resolve_model_ids(["claude:gpt-9", "vibe:glm-5-3", "claude-3-opus", ""]) == {}


def test_a_login_that_cannot_be_run_answers_no_model_ids() -> None:
    def popen(*args: Any, **kwargs: Any) -> Any:
        raise OSError("cannot start")

    backend = ClaudeBackend(executable="/usr/bin/claude", popen=popen, killer=lambda proc: None)
    assert backend.resolve_model_ids(["claude:opus"]) == {}
    assert ClaudeBackend(which=lambda name: None, popen=popen).resolve_model_ids(["claude:opus"]) == {}


def test_an_id_that_only_looks_like_an_alias_is_not_attested() -> None:
    assert alias_of_model_id("claude-opus-5-6") == "opus"
    assert alias_of_model_id("my-opus-model") == ""  # not one of the CLI's own ids
    assert alias_of_model_id("claude-opusque-4") == ""  # a word that only starts like the alias
    assert init_model_of_line(_init_line("claude-opus-5-6")) == "claude-opus-5-6"
    assert init_model_of_line(json.dumps({"type": "result", "model": "claude-opus-5-6"})) == ""
    assert init_model_of_line("not json") == ""


def test_quota_windows_reads_both_windows_of_a_rate_limit_event() -> None:
    readings = quota_windows([RATE_LIMIT_EVENT])

    assert [reading.pool for reading in readings] == ["claude", "claude"]
    assert [reading.window for reading in readings] == ["5h", "weekly"]
    assert [reading.percent_left for reading in readings] == [42.0, 41.7]
    assert readings[0].resets_at == datetime.fromtimestamp(1798146600, tz=timezone.utc).isoformat()
    assert {reading.source for reading in readings} == {"claude stream"}


def test_quota_windows_skips_what_it_cannot_read_and_never_raises() -> None:
    assert quota_windows([]) == []
    assert quota_windows([{"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}}]) == []
    assert quota_windows([{"type": "result", "result": "done"}]) == []
    malformed = {"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": {
        "five_hour": {"utilization": "high", "resetsAt": 1}, "seven_day": "not a window"}}}
    assert quota_windows([malformed]) == []
    # A share outside 0..1 is clamped into the reading, and a reset time that is not a number stays unknown.
    out_of_range = {"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": {
        "five_hour": {"utilization": 1.4, "resetsAt": "soon"}, "seven_day": {"utilization": -0.2}}}}
    readings = quota_windows([out_of_range])
    assert [(reading.window, reading.percent_left, reading.resets_at) for reading in readings] == [
        ("5h", 0.0, None),
        ("weekly", 100.0, None),
    ]


def test_a_dispatch_carries_the_quota_its_stream_reported(tmp_path: Path) -> None:
    result = _backend(RecordingRunner(_proc(0, _stream_with_quota()))).dispatch(
        _write_request(cwd=tmp_path, read_only=True)
    )

    assert result.status is DispatchStatus.OK
    assert [reading.window for reading in result.quota_readings] == ["5h", "weekly"]
    assert [reading.percent_left for reading in result.quota_readings] == [42.0, 41.7]
    # The reader behind the hook answers the same from a finished one-shot stream.
    assert stream_quota(_stream_with_quota()) == list(result.quota_readings)
    # A stream of an older CLI reports no windows: the result carries no reading, and the dispatch still works.
    assert _backend(RecordingRunner(_proc(0, _stream()))).dispatch(
        _write_request(cwd=tmp_path, read_only=True)
    ).quota_readings == ()


def test_a_recorded_claude_dispatch_stores_the_quota_its_stream_reported(tmp_path: Path) -> None:
    from agi_maestro import dispatch_bridge

    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    result = _backend(RecordingRunner(_proc(0, _stream_with_quota()))).dispatch(
        _write_request(cwd=tmp_path, read_only=True)
    )
    task = DispatchTask(task_type=TaskType.REPAIR, prompt="x", cwd=tmp_path, timeout_seconds=60)
    candidate = Candidate(
        ref="claude:opus", info=ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
        eligibility=Eligibility.ACTIVE,
    )

    dispatch_bridge.record_attempt(
        db, task=task, candidate=candidate, result=result,
        attempt=Attempt(ref="claude:opus", status=DispatchStatus.OK),
        task_risk="NORMAL", routing_policy_version="1",
    )

    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT pool, window, percent_left, reset_at, source FROM quota_samples ORDER BY window"
        ).fetchall()
    assert rows == [
        ("claude", "5h", 42.0, datetime.fromtimestamp(1798146600, tz=timezone.utc).isoformat(), "claude stream"),
        ("claude", "weekly", 41.7, datetime.fromtimestamp(1798538400, tz=timezone.utc).isoformat(), "claude stream"),
    ]


def test_a_stream_sample_that_cannot_be_written_never_fails_the_run(tmp_path: Path) -> None:
    from agi_maestro import model_quota

    readings = quota_windows([RATE_LIMIT_EVENT])
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")

    assert model_quota.record_stream_samples(blocker / "db.sqlite", readings) == 0
    assert model_quota.record_stream_samples(None, readings) == 0
    assert model_quota.record_stream_samples(tmp_path / "database" / "agi-maestro.db", []) == 0
