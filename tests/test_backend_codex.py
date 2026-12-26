"""The Codex CLI backend (ADR 0011): fakes only, no process is ever started.

The fixtures are real output of codex-cli 0.169: ``exec-events.jsonl`` (stdout of ``codex exec --json``),
``rollout.jsonl`` (a trimmed session file) and ``debug-models.json`` (``codex debug models``).
"""

from __future__ import annotations

import builtins
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import paths, quota_capacity
from agi_maestro.backends import codex as codex_backend
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    DispatchRequest,
    DispatchStatus,
    QuotaReading,
)
from agi_maestro.backends.codex import CodexBackend, ExecEvents, parse_events

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "codex"
THREAD_ID = "01a21d55-a7ca-72d2-a8fa-c49911bc717f"
ROLLOUT_THREAD_ID = "01a21d55-e10e-7422-b218-6f83810be1f5"
SESSION_DAY = ("2026", "11", "27")
FAR_FUTURE = 4102444800  # 2100-01-01T00:00:00Z


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _rollout(thread_id: str = THREAD_ID, model: str | None = None) -> str:
    text = _fixture("rollout.jsonl").replace(ROLLOUT_THREAD_ID, thread_id)
    if model is not None:
        text = text.replace('"model": "gpt-6-luna"', f'"model": "{model}"')
    return text


def _session_with(*, resets_at: int = FAR_FUTURE, used: float = 0.0, window: int = 43200,
                  plan: str = "free", reached: str | None = None, model: str = "gpt-6-luna") -> str:
    limits = {
        "limit_id": "codex",
        "primary": {"used_percent": used, "window_minutes": window, "resets_at": resets_at},
        "secondary": None,
        "plan_type": plan,
        "rate_limit_reached_type": reached,
    }
    records = [
        {"type": "session_meta", "payload": {"id": THREAD_ID, "cli_version": "0.169.0"}},
        {"type": "turn_context", "payload": {"model": model}},
        {"type": "event_msg", "payload": {"type": "token_count", "rate_limits": limits}},
    ]
    return "\n".join(json.dumps(record) for record in records) + "\n"


def _two_window_session(*, primary_reset: int, secondary_reset: int, reached: str | None,
                        primary_used: float = 0.0, secondary_used: float = 0.0) -> str:
    limits = {
        "limit_id": "codex",
        "primary": {"used_percent": primary_used, "window_minutes": 300, "resets_at": primary_reset},
        "secondary": {"used_percent": secondary_used, "window_minutes": 10080, "resets_at": secondary_reset},
        "plan_type": "free",
        "rate_limit_reached_type": reached,
    }
    records = [
        {"type": "session_meta", "payload": {"id": THREAD_ID}},
        {"type": "turn_context", "payload": {"model": "gpt-6-luna"}},
        {"type": "event_msg", "payload": {"type": "token_count", "rate_limits": limits}},
    ]
    return "\n".join(json.dumps(record) for record in records) + "\n"


def _session_file(day: Path, name: str, content: str) -> Path:
    day.mkdir(parents=True, exist_ok=True)
    path = day / name
    path.write_text(content, encoding="utf-8")
    return path


def _symlink_or_skip(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("this platform does not allow creating symlinks")


def _option(args: list[str], flag: str) -> str | None:
    try:
        return args[args.index(flag) + 1]
    except (ValueError, IndexError):
        return None


class FakeCodex:
    """Stands in for the codex executable: answers the probes and writes a session file, starts nothing."""

    def __init__(
        self,
        home: Path,
        *,
        version: str = "codex-cli 0.169.0",
        login_text: str = "Logged in using ChatGPT",
        login_code: int = 0,
        models: str | None = None,
        models_code: int = 0,
        exec_stdout: str | None = None,
        exec_stderr: str = "",
        exec_code: int = 0,
        timeout: bool = False,
        timeout_stderr: str = "",
        session: str | None = "default",
        session_model: str | None = None,
        last_message: str | None = None,
        raises: BaseException | None = None,
    ) -> None:
        self.home = home
        self.version = version
        self.login_text = login_text
        self.login_code = login_code
        self.models = _fixture("debug-models.json") if models is None else models
        self.models_code = models_code
        self.exec_stdout = _fixture("exec-events.jsonl") if exec_stdout is None else exec_stdout
        self.exec_stderr = exec_stderr
        self.exec_code = exec_code
        self.timeout = timeout
        self.timeout_stderr = timeout_stderr
        self.session = session
        self.session_model = session_model
        self.last_message = last_message
        self.raises = raises
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.schema_existed = False
        self.schema_text: str | None = None

    def exec_calls(self) -> list[tuple[list[str], dict[str, Any]]]:
        return [call for call in self.calls if call[0][1:2] == ["exec"]]

    def write_session(self, content: str | None = None) -> Path:
        day = self.home.joinpath("sessions", *SESSION_DAY)
        day.mkdir(parents=True, exist_ok=True)
        path = day / f"rollout-2026-11-27T14-08-18-{THREAD_ID}.jsonl"
        if content is None:
            content = _rollout(THREAD_ID, self.session_model)
        path.write_text(content, encoding="utf-8")
        return path

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(command), dict(kwargs)))
        if self.raises is not None:
            raise self.raises
        args = list(command)[1:]
        if args == ["--version"]:
            return subprocess.CompletedProcess(command, 0, self.version, "")
        if args == ["login", "status"]:
            return subprocess.CompletedProcess(command, self.login_code, "", self.login_text)
        if args == ["debug", "models"]:
            return subprocess.CompletedProcess(command, self.models_code, self.models, "")
        if args[:1] == ["exec"]:
            return self._exec(command, args, kwargs)
        raise AssertionError(f"unexpected command: {command}")

    def _exec(self, command: list[str], args: list[str],
              kwargs: dict[str, Any]) -> subprocess.CompletedProcess[str]:
        schema = _option(args, "--output-schema")
        if schema is not None:
            self.schema_existed = Path(schema).is_file()
            self.schema_text = Path(schema).read_text(encoding="utf-8")
        if self.timeout:
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout") or 1, output="",
                                            stderr=self.timeout_stderr)
        if self.session is not None:
            self.write_session(None if self.session == "default" else self.session)
        if self.last_message is not None:
            out = _option(args, "-o")
            if out is not None:
                Path(out).write_text(self.last_message, encoding="utf-8")
        return subprocess.CompletedProcess(command, self.exec_code, self.exec_stdout, self.exec_stderr)


def _make(tmp_path: Path, **fake_kwargs: Any) -> tuple[CodexBackend, FakeCodex]:
    home = tmp_path / "codex-home"
    runner = FakeCodex(home, **fake_kwargs)
    backend = CodexBackend(executable=tmp_path / "codex.exe", codex_home=home, runner=runner)
    return backend, runner


def _request(tmp_path: Path, ref: str = "codex:gpt-6-luna", **kwargs: Any) -> DispatchRequest:
    return DispatchRequest(prompt="What is 6*7?", model_ref=ref, cwd=tmp_path, **kwargs)


# --- capabilities --------------------------------------------------------------------------------------------------

def test_capabilities() -> None:
    caps = CodexBackend(executable=Path("codex")).capabilities
    assert caps.read_only_mode is True
    assert caps.native_schema_output is True
    assert caps.read_only_search is True
    assert caps.attestation is AttestationLevel.CLI_STREAM
    assert caps.session_resume is False  # ``codex exec`` has no resume flag here
    assert caps.web_access is False
    assert caps.reports_cost is False


# --- the command line ----------------------------------------------------------------------------------------------

def test_dispatch_command_line(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)
    schema = {"type": "object", "properties": {"answer": {"type": "integer"}}, "required": ["answer"]}
    result = backend.dispatch(_request(tmp_path, "codex:gpt-6-luna-high", json_schema=schema, timeout_seconds=42))

    assert result.status is DispatchStatus.OK
    calls = runner.exec_calls()
    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command[0] == str(tmp_path / "codex.exe")
    assert command[1:8] == ["exec", "--json", "--skip-git-repo-check", "-s", "read-only", "-C", str(tmp_path)]
    assert command[8:10] == ["-m", "gpt-6-luna"]  # the effort suffix is split off
    assert command[10:12] == ["-c", 'model_reasoning_effort="high"']
    assert command[12] == "--output-schema"
    assert command[14] == "-o"
    assert command[16] == "-"
    assert len(command) == 17
    assert "--ephemeral" not in command  # the session file is the only record of the model that ran
    assert "What is 6*7?" not in command  # the prompt goes on stdin
    assert kwargs["input"] == "What is 6*7?"
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["timeout"] == 42
    assert kwargs["text"] is True
    assert kwargs["capture_output"] is True
    assert runner.schema_existed is True
    assert json.loads(runner.schema_text or "") == schema


LISTED_WITH_EFFORT_SUFFIXES = {"models": [
    {"slug": "gpt-5-codex-max", "visibility": "list", "context_window": 1000, "default_reasoning_level": "max"},
    {"slug": "gpt-5-codex", "visibility": "list", "context_window": 1000, "default_reasoning_level": "medium"},
]}


def test_dispatch_passes_a_listed_slug_that_ends_in_an_effort_suffix_unchanged(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, models=json.dumps(LISTED_WITH_EFFORT_SUFFIXES),
                            session_model="gpt-5-codex-max")
    result = backend.dispatch(_request(tmp_path, "codex:gpt-5-codex-max"))

    assert result.status is DispatchStatus.OK
    command, _ = runner.exec_calls()[0]
    assert command[8:10] == ["-m", "gpt-5-codex-max"]  # listed: the suffix is part of the model's own name
    assert "-c" not in command
    assert "--output-schema" not in command
    assert command[-1] == "-"


def test_dispatch_splits_an_effort_suffix_off_an_unlisted_slug(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, models=json.dumps(LISTED_WITH_EFFORT_SUFFIXES), session_model="gpt-5-codex")
    result = backend.dispatch(_request(tmp_path, "codex:gpt-5-codex-high"))

    assert result.status is DispatchStatus.OK
    command, _ = runner.exec_calls()[0]
    assert command[8:10] == ["-m", "gpt-5-codex"]
    assert command[10:12] == ["-c", 'model_reasoning_effort="high"']


def test_dispatch_splits_the_ultra_effort_suffix(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session_model="gpt-5.6-terra")
    result = backend.dispatch(_request(tmp_path, "codex:gpt-5.6-terra-ultra"))

    assert result.status is DispatchStatus.OK
    command, _ = runner.exec_calls()[0]
    assert command[8:10] == ["-m", "gpt-5.6-terra"]
    assert command[10:12] == ["-c", 'model_reasoning_effort="ultra"']


def test_dispatch_denies_a_resume_request(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)
    result = backend.dispatch(_request(tmp_path, resume_session_id=THREAD_ID))

    assert result.status is DispatchStatus.POLICY_DENIED
    assert "resume" in result.error_message
    assert runner.calls == []  # nothing is started: a new session would not be the resumed one


@pytest.mark.parametrize("ref", ["codex:--flag", "codex:-m", "codex:gpt 6", "codex:gpt-6-luna\n",
                                 "codex:gpt-6-luna;rm", "codex:GPT-6"])
def test_dispatch_denies_a_malformed_ref(tmp_path: Path, ref: str) -> None:
    backend, runner = _make(tmp_path)
    result = backend.dispatch(_request(tmp_path, ref))

    assert result.status is DispatchStatus.POLICY_DENIED
    assert "codex:<model>" in result.error_message
    assert runner.calls == []  # a slug that could be read as a flag never reaches the command line


def test_dispatch_uses_the_backend_timeout_when_the_request_has_none(tmp_path: Path) -> None:
    home = tmp_path / "codex-home"
    runner = FakeCodex(home)
    backend = CodexBackend(executable=tmp_path / "codex.exe", codex_home=home, runner=runner, timeout_seconds=123)
    backend.dispatch(_request(tmp_path))
    _, kwargs = runner.exec_calls()[0]
    assert kwargs["timeout"] == 123


# --- parsing the answer --------------------------------------------------------------------------------------------

def test_dispatch_success_parses_text_tokens_and_session(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path)
    result = backend.dispatch(_request(tmp_path, json_schema={"type": "object"}))

    assert result.status is DispatchStatus.OK
    assert result.text == '{"answer":42}'
    assert result.structured_output == {"answer": 42}
    assert (result.input_tokens, result.output_tokens, result.thinking_tokens) == (13271, 15, 0)
    assert result.session_id == THREAD_ID
    assert result.exit_code == 0
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert result.observed_model == "gpt-6-luna"
    assert result.observed_family == "gpt"
    assert result.observed_line == "gpt-6-luna"
    assert result.error_message == ""
    assert result.details == {"plan_type": "free", "used_percent": 0.0}
    assert result.retry_after_seconds is None
    assert result.cost_usd is None
    assert result.duration_seconds >= 0.0


def test_dispatch_falls_back_to_the_last_message_file(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "turn.started"}),
        json.dumps({"type": "turn.completed",
                    "usage": {"input_tokens": 5, "output_tokens": 2, "reasoning_output_tokens": 1}}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, last_message="not json at all")
    result = backend.dispatch(_request(tmp_path, json_schema={"type": "object"}))

    assert result.status is DispatchStatus.OK
    assert result.text == "not json at all"
    assert result.structured_output is None
    assert result.thinking_tokens == 1


def test_parse_events_ignores_unknown_and_malformed_lines() -> None:
    stdout = "\n".join([
        "not json",
        json.dumps({"type": "thread.started", "thread_id": "t-1"}),
        json.dumps({"type": "something.new", "payload": {"x": 1}}),
        json.dumps({"type": "item.completed", "item": {"type": "reasoning", "text": "thinking"}}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "first"}}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "second"}}),
        json.dumps({"type": "turn.completed",
                    "usage": {"input_tokens": 3, "output_tokens": 4, "reasoning_output_tokens": 5}}),
        json.dumps({"type": "turn.failed", "error": {"message": "nope"}}),
        "[]",
    ])
    events = parse_events(stdout)
    assert events.thread_id == "t-1"
    assert events.text == "second"
    assert (events.input_tokens, events.output_tokens, events.thinking_tokens) == (3, 4, 5)
    assert events.error_message == "nope"
    assert events.turn_failed is True
    assert parse_events("") == ExecEvents()
    assert parse_events("").turn_failed is False


# --- attestation ---------------------------------------------------------------------------------------------------

def test_dispatch_detects_a_model_substitution(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, session_model="gpt-5.6-terra")
    result = backend.dispatch(_request(tmp_path, "codex:gpt-6-luna"))

    assert result.status is DispatchStatus.MODEL_SUBSTITUTED
    assert result.status.falls_back
    assert result.observed_model == "gpt-5.6-terra"
    assert result.observed_family == "gpt"
    assert result.observed_line == "gpt-5-6-terra"
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert "gpt-5.6-terra" in result.error_message


def test_dispatch_without_a_session_file_is_requested_only(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, session=None)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_model is None
    assert result.observed_family == UNKNOWN_FAMILY
    assert result.observed_line == ""
    assert result.details == {}


def test_dispatch_does_not_attest_from_a_partial_thread_id(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": "2026"}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "42"}}),
    ])
    backend, runner = _make(tmp_path, exec_stdout=events)
    runner.write_session()  # rollout-2026-11-27T14-08-18-<THREAD_ID>.jsonl contains "2026" in its name

    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_model is None


def test_dispatch_needs_the_session_meta_to_name_the_thread(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session=None)
    day = runner.home.joinpath("sessions", *SESSION_DAY)
    # The name ends with the id, but the file belongs to another session.
    _session_file(day, f"rollout-2026-11-27T14-08-18-{THREAD_ID}.jsonl",
                  _rollout("01a21d55-0000-0000-0000-000000000000"))
    # The name only contains the id.
    _session_file(day, f"rollout-2026-11-27T14-08-19-{THREAD_ID}-extra.jsonl", _rollout(THREAD_ID))

    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_model is None
    assert result.details == {}


# --- failures ------------------------------------------------------------------------------------------------------

def test_dispatch_a_failed_turn_is_not_ok(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "partial answer"}}),
        json.dumps({"type": "turn.failed", "error": {"message": "the model stopped"}}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=0)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert result.text == "partial answer"  # the intermediate answer is kept, but it is not a success
    assert "the model stopped" in result.error_message


def test_dispatch_a_failed_turn_without_a_message_is_not_ok(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "partial answer"}}),
        json.dumps({"type": "turn.failed"}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=0)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert result.error_message == "codex reported a failed turn"


def test_dispatch_an_error_event_is_not_ok(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "partial answer"}}),
        json.dumps({"type": "error", "message": "stream error"}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=0)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert "stream error" in result.error_message


def test_dispatch_a_reached_rate_limit_is_not_ok(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "partial answer"}}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=0, session=_session_with(reached="primary"))
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.status.falls_back
    assert result.retry_after_seconds is not None
    assert result.details["rate_limit_reached_type"] == "primary"


def test_dispatch_quota_exhausted_from_the_error_text(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "error", "message": "You've hit your usage limit."}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=1, session=_session_with())
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.status.falls_back
    assert result.retry_after_seconds is not None and result.retry_after_seconds > 0
    assert "usage limit" in result.error_message
    assert result.details["plan_type"] == "free"


def test_dispatch_quota_exhausted_from_the_session_log(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1}}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, session=_session_with(reached="primary"))
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.details["rate_limit_reached_type"] == "primary"


def test_dispatch_auth_required(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1,
                       exec_stderr="Error: not logged in. Run `codex login`.")
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.AUTH_REQUIRED
    assert result.status.falls_back
    assert "not logged in" in result.error_message


@pytest.mark.parametrize("stderr", [
    "stream disconnected before completion",
    "HTTP 503 Service Unavailable",
    "connection reset by peer",
])
def test_dispatch_unavailable(tmp_path: Path, stderr: str) -> None:
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr=stderr)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.UNAVAILABLE
    assert result.status.falls_back


@pytest.mark.parametrize(("stderr", "expected"), [
    # A bare number or a bare word is not an HTTP status or a login failure: these must not fall back.
    ("line 429: unexpected token", DispatchStatus.FAILED),
    ("request id 401 failed", DispatchStatus.FAILED),
    ("cannot open /home/me/login/notes.txt", DispatchStatus.FAILED),
    ("connection pool exhausted", DispatchStatus.FAILED),
    ("processed 5000 bytes", DispatchStatus.FAILED),
    # A status with its context, or its reason phrase, is one.
    ("HTTP 429 Too Many Requests", DispatchStatus.QUOTA_EXHAUSTED),
    ("status 429", DispatchStatus.QUOTA_EXHAUSTED),
    ("Too Many Requests", DispatchStatus.QUOTA_EXHAUSTED),
    ("status 401", DispatchStatus.AUTH_REQUIRED),
    ("error code 403", DispatchStatus.AUTH_REQUIRED),
    ("please log in to continue", DispatchStatus.AUTH_REQUIRED),
    ("run codex login", DispatchStatus.AUTH_REQUIRED),
    ("error code 503", DispatchStatus.UNAVAILABLE),
    ("HTTP/1.1 500 Internal Server Error", DispatchStatus.UNAVAILABLE),
    ("connection refused", DispatchStatus.UNAVAILABLE),
])
def test_dispatch_classifies_only_contextual_markers(tmp_path: Path, stderr: str,
                                                     expected: DispatchStatus) -> None:
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr=stderr)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is expected
    assert result.status.falls_back is expected.falls_back


def test_retry_after_uses_the_window_the_cli_names(tmp_path: Path) -> None:
    now = int(time.time())
    session = _two_window_session(primary_reset=now + 100, secondary_reset=now + 5000, reached="secondary")
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.retry_after_seconds is not None
    assert 4900 <= result.retry_after_seconds <= 5000  # the secondary window, not the primary one


def test_retry_after_uses_a_window_at_one_hundred_percent(tmp_path: Path) -> None:
    now = int(time.time())
    session = _two_window_session(primary_reset=now + 100, secondary_reset=now + 5000, reached=None,
                                  primary_used=10.0, secondary_used=100.0)
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr="You've hit your usage limit.",
                       session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.retry_after_seconds is not None
    assert 4900 <= result.retry_after_seconds <= 5000


def test_retry_after_falls_back_to_the_first_window(tmp_path: Path) -> None:
    now = int(time.time())
    session = _two_window_session(primary_reset=now + 100, secondary_reset=now + 5000, reached=None)
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr="usage limit reached", session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.QUOTA_EXHAUSTED
    assert result.retry_after_seconds is not None
    assert 0 <= result.retry_after_seconds <= 100


def test_retry_after_ignores_a_non_finite_reset(tmp_path: Path) -> None:
    # An earlier record whose reset cannot be read cannot prove the limit still holds.
    session = _session_with(resets_at=float("inf"), reached="primary")
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert result.retry_after_seconds is None


def test_an_earlier_limit_that_has_reset_is_ignored(tmp_path: Path) -> None:
    now = int(time.time())
    session = _two_window_session(primary_reset=now - 60, secondary_reset=now - 30, reached="primary")
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert result.retry_after_seconds is None


def test_this_runs_own_cause_wins_over_an_earlier_limit(tmp_path: Path) -> None:
    now = int(time.time())
    session = _two_window_session(primary_reset=now + 100, secondary_reset=now + 5000, reached="primary")
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr="Error: not logged in", session=session)
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.AUTH_REQUIRED


def test_dispatch_timeout(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, timeout=True)
    result = backend.dispatch(_request(tmp_path, timeout_seconds=7))

    assert result.status is DispatchStatus.TIMEOUT
    assert not result.status.falls_back
    assert "7" in result.error_message


def test_dispatch_failed(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1, exec_stderr="something odd happened")
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.FAILED
    assert not result.status.falls_back
    assert result.error_message == "something odd happened"
    assert result.stderr_tail == "something odd happened"


def test_dispatch_scrubs_the_stderr_tail(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, exec_stdout="", exec_code=1,
                       exec_stderr="error: Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz")
    result = backend.dispatch(_request(tmp_path))

    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.stderr_tail
    assert "<REDACTED>" in result.stderr_tail
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.error_message
    assert "<REDACTED>" in result.error_message


def test_dispatch_scrubs_an_error_event(tmp_path: Path) -> None:
    events = "\n".join([
        json.dumps({"type": "thread.started", "thread_id": THREAD_ID}),
        json.dumps({"type": "error", "message": "bad key sk-abcdefghijklmnopqrstuvwxyz"}),
    ])
    backend, _ = _make(tmp_path, exec_stdout=events, exec_code=1)
    result = backend.dispatch(_request(tmp_path))

    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.error_message
    assert "<REDACTED>" in result.error_message


def test_dispatch_scrubs_a_timeout_stderr(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, timeout=True,
                       timeout_stderr="Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz")
    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.TIMEOUT
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.stderr_tail
    assert "<REDACTED>" in result.stderr_tail
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.error_message


def test_dispatch_without_the_executable_is_unavailable(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex_backend.shutil, "which", lambda name: None)
    backend = CodexBackend(codex_home=tmp_path / "codex-home")

    assert backend.dispatch(_request(tmp_path)).status is DispatchStatus.UNAVAILABLE
    assert backend.discover().installed is False
    assert backend.list_models() == []
    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]


def test_dispatch_denies_write_and_foreign_refs(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)

    write = backend.dispatch(_request(tmp_path, read_only=False))
    assert write.status is DispatchStatus.POLICY_DENIED
    assert "phase 3" in write.error_message

    foreign = backend.dispatch(_request(tmp_path, "vibe:glm-5-3"))
    assert foreign.status is DispatchStatus.POLICY_DENIED
    assert "codex:<model>" in foreign.error_message

    for ref in ("codex:", "codex", "agy:gemini-4-neon"):
        assert backend.dispatch(_request(tmp_path, ref)).status is DispatchStatus.POLICY_DENIED
    assert runner.calls == []


def test_dispatch_removes_its_temp_files(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)
    result = backend.dispatch(_request(tmp_path, json_schema={"type": "object"}))

    assert result.status is DispatchStatus.OK
    command, _ = runner.exec_calls()[0]
    schema_path = Path(_option(command, "--output-schema") or "")
    last_message = Path(_option(command, "-o") or "")
    assert runner.schema_existed is True
    assert not schema_path.exists()
    assert not last_message.exists()
    assert not schema_path.parent.exists()


def test_dispatch_ignores_temp_cleanup_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    real = codex_backend.tempfile.TemporaryDirectory

    def factory(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(codex_backend.tempfile, "TemporaryDirectory", factory)
    backend, _ = _make(tmp_path)

    assert backend.dispatch(_request(tmp_path)).status is DispatchStatus.OK
    # A timed-out codex may still hold schema.json: a failed cleanup must not turn the result into FAILED.
    assert seen["ignore_cleanup_errors"] is True


# --- the child environment -----------------------------------------------------------------------------------------

def test_dispatch_tells_the_cli_the_injected_codex_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_TEST_SENTINEL", "kept")
    backend, runner = _make(tmp_path)
    backend.dispatch(_request(tmp_path))

    _, kwargs = runner.exec_calls()[0]
    assert Path(kwargs["env"]["CODEX_HOME"]) == tmp_path / "codex-home"
    assert kwargs["env"]["AGI_MAESTRO_TEST_SENTINEL"] == "kept"  # built from os.environ, not from scratch
    assert all(Path(call[1]["env"]["CODEX_HOME"]) == tmp_path / "codex-home" for call in runner.calls)


def test_dispatch_tells_the_cli_the_codex_home_from_the_environment(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "codex-home"
    monkeypatch.setenv("AGI_MAESTRO_CODEX_HOME", str(home))
    runner = FakeCodex(home)
    backend = CodexBackend(executable=tmp_path / "codex.exe", runner=runner)

    result = backend.dispatch(_request(tmp_path))

    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.CLI_STREAM  # the session was found in the same home
    _, kwargs = runner.exec_calls()[0]
    assert Path(kwargs["env"]["CODEX_HOME"]) == home.resolve()


def test_dispatch_inherits_the_environment_without_an_overridden_home(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_CODEX_HOME", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(codex_backend.paths, "codex_home", lambda: tmp_path / "codex-home")
    runner = FakeCodex(tmp_path / "codex-home")
    backend = CodexBackend(executable=tmp_path / "codex.exe", runner=runner)

    backend.dispatch(_request(tmp_path))

    _, kwargs = runner.exec_calls()[0]
    assert kwargs["env"] is None  # nothing to add: the child inherits the environment


# --- discovery -----------------------------------------------------------------------------------------------------

def test_discover(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)
    runner.write_session()
    discovery = backend.discover()

    assert discovery.backend == "codex"
    assert discovery.installed is True
    assert discovery.executable == tmp_path / "codex.exe"
    assert discovery.version == "codex-cli 0.169.0"
    assert discovery.logged_in is True
    assert discovery.plan == "free"
    assert discovery.features == ()
    assert "plan 'free'" in discovery.notes[0]
    assert "token_count" in discovery.notes[0]
    assert str(tmp_path / "codex-home" / "sessions") in discovery.notes[0]


@pytest.mark.parametrize(("text", "code", "expected"), [
    ("Logged in using ChatGPT", 0, True),
    ("Not logged in", 1, False),
    ("You are not logged in. Run codex login.", 0, False),
    ("something unexpected", 1, None),
    ("", 0, None),
])
def test_discover_login_variants(tmp_path: Path, text: str, code: int, expected: bool | None) -> None:
    backend, _ = _make(tmp_path, login_text=text, login_code=code)
    assert backend.discover().logged_in is expected


def test_discover_without_a_session_log(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path)
    discovery = backend.discover()

    assert discovery.plan is None
    assert "plan unknown" in discovery.notes[0]


def test_discover_without_the_executable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex_backend.shutil, "which", lambda name: None)
    discovery = CodexBackend(codex_home=tmp_path / "codex-home").discover()

    assert discovery.installed is False
    assert discovery.executable is None
    assert discovery.plan is None


# --- models --------------------------------------------------------------------------------------------------------

def test_list_models_from_the_fixture(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path)
    models = backend.list_models()

    assert [m.ref for m in models] == ["codex:gpt-6-luna", "codex:gpt-5.6-terra", "codex:gpt-5.6-luna"]
    by_ref = {m.ref: m for m in models}
    luna = by_ref["codex:gpt-6-luna"]
    assert luna.provider_model_id == "gpt-6-luna"
    assert luna.family == "gpt"
    assert luna.line == "gpt-6-luna"
    assert luna.effort == "medium"
    assert luna.context_tokens == 272000
    assert luna.quota_pool == "codex"
    assert by_ref["codex:gpt-5.6-terra"].line == "gpt-5-6-terra"
    assert all(m.family == "gpt" for m in models)
    assert "codex:gpt-reserve" not in by_ref  # visibility "hide"
    assert "codex:codex-auto-review" not in by_ref


def test_list_models_skips_hidden_and_invalid_slugs(tmp_path: Path) -> None:
    payload = {"models": [
        {"slug": "o5-mini", "visibility": "list", "context_window": 1000, "default_reasoning_level": "low"},
        {"slug": "GPT 6", "visibility": "list", "context_window": 1000},
        {"slug": "gpt-hidden", "visibility": "hide", "context_window": 1000},
        {"slug": "", "visibility": "list"},
        {"slug": "gpt-6-luna", "visibility": "list", "context_window": 0, "default_reasoning_level": None},
    ]}
    backend, _ = _make(tmp_path, models=json.dumps(payload))
    models = backend.list_models()

    assert [m.ref for m in models] == ["codex:o5-mini", "codex:gpt-6-luna"]
    assert models[0].family == UNKNOWN_FAMILY
    assert models[0].line == "o5-mini"
    assert models[1].context_tokens is None
    assert models[1].effort is None


@pytest.mark.parametrize("stdout", ["not json", '{"models": "nope"}', "", "[]"])
def test_list_models_failure_is_empty(tmp_path: Path, stdout: str) -> None:
    backend, _ = _make(tmp_path, models=stdout)
    assert backend.list_models() == []


def test_list_models_non_zero_exit_is_empty(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path, models_code=1)
    assert backend.list_models() == []


# --- quota ---------------------------------------------------------------------------------------------------------

def test_read_quota_windows_and_resets_at(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path)
    runner.write_session()
    readings = backend.read_quota()

    assert len(readings) == 1
    reading = readings[0]
    assert reading.pool == "codex"  # the pool the models name; the window is in the source
    assert reading.percent_left == 100.0
    assert reading.resets_at == "2026-12-27T14:08:08+00:00"
    assert reading.source == "codex session log (30d window)"
    assert reading.is_known


def test_read_quota_reads_both_windows(tmp_path: Path) -> None:
    limits = {
        "limit_id": "codex",
        "primary": {"used_percent": 42.5, "window_minutes": 300, "resets_at": FAR_FUTURE},
        "secondary": {"used_percent": 100.0, "window_minutes": 10080, "resets_at": FAR_FUTURE},
        "plan_type": "free",
        "rate_limit_reached_type": None,
    }
    session = "\n".join(json.dumps(record) for record in [
        {"type": "turn_context", "payload": {"model": "gpt-6-luna"}},
        {"type": "event_msg", "payload": {"type": "token_count", "rate_limits": limits}},
    ])
    backend, runner = _make(tmp_path, session=session)
    runner.write_session(session)
    readings = backend.read_quota()

    assert [r.pool for r in readings] == ["codex", "codex"]
    # The weekly window is named the way the capacity table knows it, so the dashboard shows a window and the
    # small-pool rule can read it (models-b-9).
    assert [r.source for r in readings] == ["codex session log (5h window)",
                                            "codex session log (weekly window)"]
    assert [r.percent_left for r in readings] == [57.5, 0.0]
    assert all(r.resets_at == "2100-01-01T00:00:00+00:00" for r in readings)
    assert quota_capacity.window_length(readings[1].window) == 3
    assert quota_capacity.window_length(readings[0].window) == 0


def test_every_quota_reading_uses_the_pool_the_models_name(tmp_path: Path) -> None:
    session = _two_window_session(primary_reset=FAR_FUTURE, secondary_reset=FAR_FUTURE, reached=None)
    backend, runner = _make(tmp_path, session=session)
    runner.write_session(session)

    readings = backend.read_quota()

    assert {r.pool for r in readings} == {"codex"}
    assert {m.quota_pool for m in backend.list_models()} == {"codex"}  # the dispatcher can link them


def test_read_quota_falls_back_to_an_earlier_session_file(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session=None)
    day = runner.home.joinpath("sessions", *SESSION_DAY)
    _session_file(day, "rollout-2026-11-27T14-08-18-01a21d55-0000-0000-0000-000000000001.jsonl",
                  _session_with())
    # The newest run failed before its token_count: it has no rate limits at all.
    _session_file(day, "rollout-2026-11-27T15-08-18-01a21d55-0000-0000-0000-000000000002.jsonl",
                  json.dumps({"type": "session_meta", "payload": {"id": "01a21d55-0000-0000-0000-000000000002"}}))

    readings = backend.read_quota()

    assert [r.pool for r in readings] == ["codex"]
    assert readings[0].percent_left == 100.0
    assert backend.discover().plan == "free"


@pytest.mark.parametrize(("used", "left"), [(0.0, 100.0), (42.5, 57.5), (100.0, 0.0), (120.0, 0.0), (-5.0, 100.0)])
def test_read_quota_clamps_percent_left(tmp_path: Path, used: float, left: float) -> None:
    session = _session_with(used=used)
    backend, runner = _make(tmp_path, session=session)
    runner.write_session(session)
    assert backend.read_quota()[0].percent_left == left


@pytest.mark.parametrize("used", [float("nan"), float("inf"), float("-inf")])
def test_read_quota_ignores_a_non_finite_percent(tmp_path: Path, used: float) -> None:
    session = _session_with(used=used)  # json.dumps writes NaN / Infinity, which json.loads accepts
    backend, runner = _make(tmp_path, session=session)
    runner.write_session(session)

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]


@pytest.mark.parametrize("window", [0, -5, float("nan"), float("inf")])
def test_read_quota_ignores_a_non_positive_or_non_finite_window(tmp_path: Path, window: float) -> None:
    session = _session_with(window=window)
    backend, runner = _make(tmp_path, session=session)
    runner.write_session(session)

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]


def test_read_quota_unknown_without_a_session(tmp_path: Path) -> None:
    backend, _ = _make(tmp_path)
    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]


# --- the session log -----------------------------------------------------------------------------------------------

def test_a_symlinked_rollout_file_is_ignored(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session=None)
    day = runner.home.joinpath("sessions", *SESSION_DAY)
    day.mkdir(parents=True, exist_ok=True)
    secret = runner.home / "auth.json"
    secret.write_text(_session_with(), encoding="utf-8")
    _symlink_or_skip(day / f"rollout-2026-11-27T14-08-18-{THREAD_ID}.jsonl", secret)

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]
    result = backend.dispatch(_request(tmp_path))
    assert result.attestation is AttestationLevel.REQUESTED_ONLY
    assert result.observed_model is None


def test_a_symlinked_day_directory_is_ignored(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session=None)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / f"rollout-2026-11-27T14-08-18-{THREAD_ID}.jsonl").write_text(_session_with(), encoding="utf-8")
    month = runner.home / "sessions" / "2026" / "11"
    month.mkdir(parents=True, exist_ok=True)
    _symlink_or_skip(month / "28", elsewhere, directory=True)

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]
    assert backend.discover().plan is None


# --- paths ---------------------------------------------------------------------------------------------------------

def test_codex_home_env_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_CODEX_HOME", str(tmp_path / "a"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "b"))
    assert paths.codex_home() == (tmp_path / "a").resolve()

    monkeypatch.delenv("AGI_MAESTRO_CODEX_HOME", raising=False)
    assert paths.codex_home() == (tmp_path / "b").resolve()

    monkeypatch.delenv("CODEX_HOME", raising=False)
    assert paths.codex_home() == (paths.user_home() / ".codex").resolve()

    assert paths.codex_home({"AGI_MAESTRO_CODEX_HOME": str(tmp_path / "c")}) == (tmp_path / "c").resolve()
    assert paths.codex_home({"CODEX_HOME": str(tmp_path / "d")}) == (tmp_path / "d").resolve()
    assert paths.codex_home({"HOME": str(tmp_path / "h")}) == (tmp_path / "h" / ".codex").resolve()


def test_codex_home_overridden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_CODEX_HOME", raising=False)
    assert paths.codex_home_overridden() is False
    assert paths.codex_home_overridden({"CODEX_HOME": "/x"}) is False  # the child inherits it anyway
    assert paths.codex_home_overridden({"AGI_MAESTRO_CODEX_HOME": "/x"}) is True
    monkeypatch.setenv("AGI_MAESTRO_CODEX_HOME", "/x")
    assert paths.codex_home_overridden() is True


# --- credentials ---------------------------------------------------------------------------------------------------

def test_auth_json_is_never_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "codex-home"
    day = home.joinpath("sessions", *SESSION_DAY)
    day.mkdir(parents=True)
    sentinel = '{"OPENAI_API_KEY": "sk-sentinel"}'
    (home / "auth.json").write_text(sentinel, encoding="utf-8")
    (day / f"rollout-2026-11-27T14-08-18-{THREAD_ID}.jsonl").write_text(_rollout(), encoding="utf-8")

    real_open = builtins.open
    real_path_open = Path.open
    real_read_text = Path.read_text
    real_read_bytes = Path.read_bytes
    real_os_open = os.open
    touched: list[str] = []

    def guard(target: Any) -> None:
        try:
            name = Path(target).name
        except TypeError:
            return
        if name == "auth.json":
            touched.append(str(target))

    def guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        guard(file)
        return real_open(file, *args, **kwargs)

    def guarded_path_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        guard(self)
        return real_path_open(self, *args, **kwargs)

    def guarded_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        guard(self)
        return real_read_text(self, *args, **kwargs)

    def guarded_read_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
        guard(self)
        return real_read_bytes(self, *args, **kwargs)

    def guarded_os_open(path: Any, *args: Any, **kwargs: Any) -> int:
        guard(path)
        return real_os_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(Path, "open", guarded_path_open)
    monkeypatch.setattr(Path, "read_text", guarded_read_text)
    monkeypatch.setattr(Path, "read_bytes", guarded_read_bytes)
    monkeypatch.setattr(os, "open", guarded_os_open)

    runner = FakeCodex(home)
    backend = CodexBackend(executable=tmp_path / "codex.exe", codex_home=home, runner=runner)
    assert backend.discover().plan == "free"
    assert backend.list_models()
    assert backend.read_quota()[0].pool == "codex"
    assert backend.dispatch(_request(tmp_path)).status is DispatchStatus.OK
    assert touched == []  # recorded, not raised: an AssertionError would be swallowed by the backend's handlers
    with real_open(home / "auth.json", encoding="utf-8") as handle:
        assert handle.read() == sentinel


# --- nothing escapes -----------------------------------------------------------------------------------------------

def test_nothing_escapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend, _ = _make(tmp_path, raises=RuntimeError("boom"))

    discovery = backend.discover()
    assert discovery.installed is False
    assert "discovery failed" in discovery.notes[0]
    assert backend.list_models() == []
    result = backend.dispatch(_request(tmp_path))
    assert result.status is DispatchStatus.FAILED
    assert "boom" in result.error_message

    # The runner is not involved in read_quota: its own exception boundary needs a failing session log.
    def boom(self: CodexBackend) -> list[Path]:
        raise RuntimeError("boom")

    monkeypatch.setattr(CodexBackend, "_session_files", boom)
    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]
    assert backend.discover().installed is False  # discovery reports the failure instead of raising


def test_a_broken_session_log_is_ignored(tmp_path: Path) -> None:
    backend, runner = _make(tmp_path, session="{not json\n\n[]\n")
    runner.write_session("{not json\n\n[]\n")

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]
    assert backend.discover().plan is None
    result = backend.dispatch(_request(tmp_path))
    assert result.status is DispatchStatus.OK
    assert result.attestation is AttestationLevel.REQUESTED_ONLY


def test_a_codex_home_that_is_a_file_is_ignored(tmp_path: Path) -> None:
    home = tmp_path / "codex-home"
    home.write_text("not a directory", encoding="utf-8")
    runner = FakeCodex(home)
    backend = CodexBackend(executable=tmp_path / "codex.exe", codex_home=home, runner=runner)

    assert backend.read_quota() == [QuotaReading.unknown("codex", source="codex session log")]
    assert backend.discover().plan is None
