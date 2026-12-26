"""The agy backend (ADR 0011 §1): the Antigravity CLI behind the backend interface.

Fakes only: no test here starts agy, reads a real conversation database or touches the network.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from agi_maestro.agy_adapter import AgyDispatchResult
from agi_maestro.backends import agy as agy_backend
from agi_maestro.backends.agy import AGY_ERROR_CODE_MAP, AGY_STATUS_MAP, WRITE_PROMPT_NOTE, AgyBackend
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    Backend,
    DispatchRequest,
    DispatchStatus,
    WriteMode,
)
from agi_maestro.model_attestation import (
    AttestationResult,
    AttestationStatus,
    parse_gen_metadata_blob,
    parse_generation_usage,
)

MODEL = "gemini-4-hydrogen-high"
REF = f"agy:{MODEL}"
CONVERSATION_ID = "3f2b1c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
SCHEMA = {"type": "object", "required": ["findings"], "properties": {"findings": {"type": "array"}}}
LISTING = "gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\ngemini-4-argon-medium\tGemini 4 Argon (Medium)\n"


class FakeAdapter:
    """Stands in for ``AntigravityCliAdapter``: records the dispatch call and returns a canned result."""

    def __init__(self, *, executable: Path | None = None, result: AgyDispatchResult | None = None,
                 raises: BaseException | None = None,
                 on_dispatch: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.executable = executable
        self.result = result
        self.raises = raises
        self.on_dispatch = on_dispatch
        self.calls: list[dict[str, Any]] = []
        self.schema_seen: dict[str, Any] | None = None
        self.hooks_seen: list[bytes | None] = []

    def discover_executable(self) -> Path | None:
        return self.executable

    def dispatch(self, **kwargs: Any) -> AgyDispatchResult:
        self.calls.append(kwargs)
        hooks = Path(kwargs["cwd"]) / ".agents" / "hooks.json"
        self.hooks_seen.append(hooks.read_bytes() if hooks.is_file() else None)
        schema_path = kwargs.get("json_schema_path")
        if schema_path is not None:
            path = Path(schema_path)
            self.schema_seen = {"path": path, "exists": path.is_file(),
                                "content": json.loads(path.read_text(encoding="utf-8"))}
        if self.on_dispatch is not None:
            self.on_dispatch(kwargs)
        if self.raises is not None:
            raise self.raises
        assert self.result is not None
        return self.result


def _agy_result(**overrides: Any) -> AgyDispatchResult:
    fields: dict[str, Any] = {
        "ok": True,
        "status": "SUCCESS",
        "requested_model": MODEL,
        "observed_model": MODEL,
        "conversation_id": None,
        "response_text": "the answer",
        "input_tokens": 11,
        "output_tokens": 22,
        "thinking_tokens": 33,
        "total_tokens": 66,
        "execution_duration": 1.25,
        "command": ["agy", "-p", "prompt"],
        "returncode": 0,
        "stdout": "",
        "stderr": "",
    }
    fields.update(overrides)
    return AgyDispatchResult(**fields)


def _attestation(status: str, observed: str | None = None) -> AttestationResult:
    return AttestationResult(
        status=status,
        is_attested=status == AttestationStatus.RUNTIME_ATTESTED,
        conversation_id=CONVERSATION_ID,
        expected_model=MODEL,
        observed_model=observed,
        display_model_name=None,
        db_path=None,
        details="",
    )


def _backend(adapter: FakeAdapter, **kwargs: Any) -> AgyBackend:
    return AgyBackend(adapter=adapter, **kwargs)


def _request(**overrides: Any) -> DispatchRequest:
    fields: dict[str, Any] = {"prompt": "Audit this", "model_ref": REF, "cwd": Path(".")}
    fields.update(overrides)
    return DispatchRequest(**fields)


def _raise_oserror() -> dict[str, float] | None:
    raise OSError("no quota")


def test_name_and_capabilities() -> None:
    backend = _backend(FakeAdapter())
    assert isinstance(backend, Backend) and backend.name == "agy"
    caps = backend.capabilities
    assert caps.read_only_mode and caps.native_schema_output and caps.read_only_search
    assert caps.attestation is AttestationLevel.RUNTIME_ATTESTED
    assert caps.session_resume and caps.web_access and not caps.reports_cost
    assert caps.write_mode is WriteMode.FILE_TOOLS


# --- the status table ---------------------------------------------------------------------------------

def test_the_status_table_covers_every_adapter_status_and_error_code() -> None:
    assert set(AGY_STATUS_MAP) == {
        "SUCCESS", "PROVIDER_QUOTA_EXHAUSTED", "CLI_AUTHENTICATION_FAILED",
        "CLI_UNAVAILABLE", "CLI_TIMEOUT", "INVALID_MODEL", "REPAIR_WORKER_DISABLED", "PERMISSION_TEST_FAILED",
        "CLI_CANCELLED", "CLI_EXECUTION_FAILED", "FAILED",
    }
    assert set(AGY_ERROR_CODE_MAP) == {
        "REPAIR_WORKER_WRITABLE_DISPATCH_DISABLED", "INVALID_PROMPT_OR_MODEL",
        "CLI_UNAVAILABLE", "TIMEOUT", "AUTHENTICATION_FAILED", "PROVIDER_QUOTA_EXHAUSTED", "CANCELLED",
        "SUBPROCESS_ERROR", "NONZERO_EXIT", "INCOMPLETE_STREAM",
    }


@pytest.mark.parametrize("agy_status", sorted(AGY_STATUS_MAP))
def test_every_adapter_status_maps_to_a_dispatch_status(agy_status: str) -> None:
    adapter = FakeAdapter(result=_agy_result(status=agy_status, ok=agy_status == "SUCCESS"))
    res = _backend(adapter).dispatch(_request())
    assert res.status is AGY_STATUS_MAP[agy_status]
    assert res.details["agy_status"] == agy_status


def test_an_unknown_status_falls_back_to_the_error_code() -> None:
    known = FakeAdapter(result=_agy_result(status="SOMETHING_NEW", ok=False, error_code="TIMEOUT"))
    assert _backend(known).dispatch(_request()).status is DispatchStatus.TIMEOUT
    unknown = FakeAdapter(result=_agy_result(status="SOMETHING_NEW", ok=False, error_code="WHATEVER"))
    assert _backend(unknown).dispatch(_request()).status is DispatchStatus.FAILED


def test_an_empty_conversation_id_is_a_transient_unavailable() -> None:
    """The CLI refused to open a conversation under parallel load: not an answer, so the dispatcher falls back."""
    adapter = FakeAdapter(result=_agy_result(
        status="CLI_EXECUTION_FAILED", ok=False, error_code="NONZERO_EXIT",
        error_message="failed to start conversation: backend returned an empty conversation id",
    ))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.UNAVAILABLE
    assert res.status.falls_back is True
    # The same wording in the stderr tail is enough: the adapter reports it there too.
    stderr_only = FakeAdapter(result=_agy_result(
        status="FAILED", ok=False, error_code="INCOMPLETE_STREAM",
        stderr="Error: empty conversation id",
    ))
    assert _backend(stderr_only).dispatch(_request()).status is DispatchStatus.UNAVAILABLE
    # A successful answer is never turned into a fallback by a stray mention of the phrase.
    ok = FakeAdapter(result=_agy_result(response_text="the code says: empty conversation id"))
    assert _backend(ok).dispatch(_request()).status is DispatchStatus.OK


def test_quota_exhaustion_keeps_the_retry_hint() -> None:
    adapter = FakeAdapter(result=_agy_result(status="PROVIDER_QUOTA_EXHAUSTED", ok=False,
                                             error_code="PROVIDER_QUOTA_EXHAUSTED", retry_after_seconds=90))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.QUOTA_EXHAUSTED and res.retry_after_seconds == 90


def test_details_carry_the_adapter_diagnostics() -> None:
    adapter = FakeAdapter(result=_agy_result(status="CLI_TIMEOUT", ok=False, error_code="TIMEOUT",
                                             error_message="Process timed out after 5s"))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.TIMEOUT
    assert res.details == {"agy_status": "CLI_TIMEOUT", "error_code": "TIMEOUT", "attestation_status": None,
                           "web_tool_calls": 0}
    assert res.error_message == "Process timed out after 5s"


# --- dispatch -----------------------------------------------------------------------------------------

def test_dispatch_runs_agy_in_plan_mode_isolated(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(cwd=tmp_path, timeout_seconds=42))
    call = adapter.calls[0]
    assert call["prompt"] == "Audit this" and call["model_id"] == MODEL and call["cwd"] == tmp_path
    assert call["mode"] == "plan" and call["isolated"] is True and call["timeout_seconds"] == 42
    assert call["json_schema_path"] is None
    # Eligibility and the dispatcher decide which model runs; the adapter only checks the hard policy.
    assert call["probe"] is True
    assert res.status is DispatchStatus.OK and res.requested_model == REF
    assert res.text == "the answer" and res.error_message == ""
    assert (res.input_tokens, res.output_tokens, res.thinking_tokens) == (11, 22, 33)
    assert res.duration_seconds == 1.25 and res.exit_code == 0


def test_the_json_schema_is_written_passed_and_deleted(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(cwd=tmp_path, json_schema=SCHEMA))
    seen = adapter.schema_seen
    assert seen is not None and seen["exists"] and seen["content"] == SCHEMA
    assert not seen["path"].exists()  # removed once the dispatch returned
    assert res.status is DispatchStatus.OK


def test_the_schema_file_is_deleted_when_the_adapter_raises() -> None:
    adapter = FakeAdapter(raises=RuntimeError("boom"))
    res = _backend(adapter).dispatch(_request(json_schema=SCHEMA))
    assert res.status is DispatchStatus.FAILED and "RuntimeError" in res.error_message
    assert adapter.schema_seen is not None and not adapter.schema_seen["path"].exists()


def test_a_write_dispatch_runs_accept_edits_behind_the_gate(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))
    call = adapter.calls[0]
    assert call["mode"] == "accept-edits" and call["allow_write"] is True
    assert call["isolated"] is True and call["cwd"] == tmp_path
    assert call["prompt"].endswith(WRITE_PROMPT_NOTE)
    assert res.status is DispatchStatus.OK and res.requested_model == REF
    # The gate was installed for the run and removed afterwards.
    assert adapter.hooks_seen and adapter.hooks_seen[0] is not None
    assert b"agy_gate.py" in adapter.hooks_seen[0]
    assert not (tmp_path / ".agents").exists()


def test_a_write_dispatch_removes_the_gate_when_the_run_raises(tmp_path: Path) -> None:
    adapter = FakeAdapter(raises=RuntimeError("boom"))
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED and "RuntimeError" in res.error_message
    assert adapter.hooks_seen and adapter.hooks_seen[0] is not None
    assert not (tmp_path / ".agents").exists()


def test_a_write_dispatch_fails_when_the_hooks_file_is_tampered_with(tmp_path: Path) -> None:
    def tamper(_kwargs: dict[str, Any]) -> None:
        (tmp_path / ".agents" / "hooks.json").write_text("{}", encoding="utf-8")

    adapter = FakeAdapter(result=_agy_result(), on_dispatch=tamper)
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED
    assert "hooks" in res.error_message
    assert not (tmp_path / ".agents").exists()


def test_a_write_dispatch_keeps_an_existing_hooks_file(tmp_path: Path) -> None:
    directory = tmp_path / ".agents"
    directory.mkdir()
    hooks = directory / "hooks.json"
    original = b'{"project": {}}\n'
    hooks.write_bytes(original)
    (directory / "mcp_config.json").write_text('{"mcpServers": {"own": {"command": "own"}}}', encoding="utf-8")
    seen: list[list[str]] = []
    adapter = FakeAdapter(result=_agy_result(),
                          on_dispatch=lambda _kwargs: seen.append(sorted(p.name for p in directory.iterdir())))
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))
    assert res.status is DispatchStatus.OK
    # During the run agy saw the gate and nothing of the repository's own; afterwards everything is back.
    assert seen == [["hooks.json"]] and b"project" not in (adapter.hooks_seen[0] or b"")
    assert hooks.read_bytes() == original and (directory / "mcp_config.json").is_file()


def test_a_write_dispatch_fails_when_agy_ran_a_call_the_gate_never_saw(tmp_path: Path) -> None:
    """agy runs a tool call whose hook could not start (since 1.5.25), so the gate's log is compared with the calls."""
    def step(tool: str, state: str) -> dict[str, Any]:
        return {"step_update": {"tool_name": tool, "state": state}}

    def judge(tool: str, decision: str) -> Callable[[dict[str, Any]], None]:
        def _judge(kwargs: dict[str, Any]) -> None:
            command = json.loads((Path(kwargs["cwd"]) / ".agents" / "hooks.json").read_text(encoding="utf-8"))[
                "agimaestro-gate"]["PreToolUse"][0]["hooks"][0]["command"]
            log = Path(command.split("--log", 1)[1].strip().strip("'\""))
            log.write_text(json.dumps({"mode": "write", "tool": tool, "decision": decision}) + "\n", encoding="utf-8")
        return _judge

    def run(events: list[dict[str, Any]], on_dispatch: Any = None) -> DispatchResult:
        adapter = FakeAdapter(result=_agy_result(events=events), on_dispatch=on_dispatch)
        return _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))

    bypassed = run([step("run_command", "ACTIVE"), step("run_command", "DONE")])
    assert bypassed.status is DispatchStatus.FAILED and "run_command (1)" in bypassed.error_message
    twice = run([step("write_file", "DONE"), step("write_file", "DONE")], judge("write_file", "allow"))
    assert twice.status is DispatchStatus.FAILED and "write_file (1)" in twice.error_message
    judged = run([step("write_file", "DONE"), step("finish", "DONE")], judge("write_file", "allow"))
    assert judged.status is DispatchStatus.OK
    refused = run([step("run_command", "ERROR")], judge("run_command", "deny"))
    assert refused.status is DispatchStatus.OK


@pytest.mark.parametrize("name", [".agents", ".agent"])
def test_a_repository_that_configures_agy_is_read_from_outside(tmp_path: Path, name: str) -> None:
    """agy starts the hooks and MCP servers a repository names, without asking in `-p` mode (ADR 0026 §2)."""
    repository = tmp_path / "repo"
    inner = repository / "src"
    inner.mkdir(parents=True)
    (repository / ".git").mkdir()
    plain = FakeAdapter(result=_agy_result())
    _backend(plain).dispatch(_request(cwd=inner))
    assert plain.calls[0]["cwd"] == inner and plain.calls[0]["read_root"] is None

    (repository / name).mkdir()
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(cwd=inner, prompt="Look at a.py"))
    call = adapter.calls[0]
    workspace = Path(call["cwd"])
    assert res.status is DispatchStatus.OK
    assert not workspace.is_relative_to(repository) and list(workspace.iterdir()) == []
    assert call["read_root"] == inner.resolve()
    assert str(inner.resolve()) in call["prompt"] and call["prompt"].endswith("Look at a.py")


def test_the_session_settings_allow_reading_the_repository_and_nothing_else() -> None:
    from agi_maestro.agy_adapter import ISOLATED_SESSION_SETTINGS, session_settings

    assert session_settings() == ISOLATED_SESSION_SETTINGS
    document = json.loads(session_settings(Path("/srv/app")))
    assert document["permissions"]["allow"] == [f"read_file({Path('/srv/app').as_posix()}/**)"]
    assert document["permissions"]["deny"] == ["mcp(*)", "command(*)"]


def test_the_requested_line_is_known_before_the_first_catalogue(tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """A new installation has no model catalogue yet, and every agy answer looked like another model's."""
    from agi_maestro.backends import agy as module

    seen: dict[str, Any] = {}
    monkeypatch.setattr(module, "attest_conversation_model", lambda *_a, **kwargs: seen.update(kwargs))
    backend = _backend(FakeAdapter(result=_agy_result()))
    monkeypatch.setattr(backend, "_model_lines", lambda: None)
    backend._attest("id", "gemini-4-hydrogen-low")
    assert seen["known_model_lines"] == frozenset({"gemini-4-hydrogen"})


def test_a_write_dispatch_maps_the_result_like_a_read_dispatch(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result(status="CLI_TIMEOUT", ok=False, error_code="TIMEOUT",
                                             error_message="Process timed out after 5s"))
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path))
    assert res.status is DispatchStatus.TIMEOUT and res.error_message == "Process timed out after 5s"


def test_a_write_dispatch_with_an_empty_prompt_is_refused(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(read_only=False, cwd=tmp_path, prompt="   "))
    assert res.status is DispatchStatus.FAILED and adapter.calls == []


def test_a_read_dispatch_does_not_install_the_gate(tmp_path: Path) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(cwd=tmp_path))
    call = adapter.calls[0]
    assert call["mode"] == "plan" and not call.get("allow_write")
    assert adapter.hooks_seen == [None]
    assert not (tmp_path / ".agents").exists()
    assert res.status is DispatchStatus.OK


@pytest.mark.parametrize("ref", ["vibe:zai-glm-5-3-flash", "codex:gpt-5", "not a ref", ""])
def test_a_foreign_or_malformed_ref_is_denied(ref: str) -> None:
    adapter = FakeAdapter(result=_agy_result())
    res = _backend(adapter).dispatch(_request(model_ref=ref))
    assert res.status is DispatchStatus.POLICY_DENIED and adapter.calls == []


def test_no_exception_escapes_a_raising_adapter() -> None:
    res = _backend(FakeAdapter(raises=RuntimeError("boom"))).dispatch(_request())
    assert res.status is DispatchStatus.FAILED and "RuntimeError" in res.error_message
    assert res.requested_model == REF


def test_structured_output_comes_from_the_result_event() -> None:
    events = [{"event": "init"}, {"event": "result", "result": {"status": "SUCCESS",
                                                                "structured_output": {"findings": []}}}]
    res = _backend(FakeAdapter(result=_agy_result(events=events))).dispatch(_request())
    assert res.structured_output == {"findings": []}


def test_the_stderr_tail_is_redacted_and_truncated() -> None:
    stderr = "A" * 2500 + " token=supersecretvalue123"
    adapter = FakeAdapter(result=_agy_result(status="CLI_EXECUTION_FAILED", ok=False, error_code="NONZERO_EXIT",
                                             returncode=2, stderr=stderr))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.FAILED and res.exit_code == 2
    assert "supersecretvalue123" not in res.stderr_tail and "<REDACTED>" in res.stderr_tail
    assert res.stderr_tail.startswith("A") and len(res.stderr_tail) <= 2000 + len("<REDACTED>")


# --- attestation --------------------------------------------------------------------------------------

def test_a_runtime_attested_conversation_is_attested(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_attest(conversation_id: str, expected_model: str, **kwargs: Any) -> AttestationResult:
        calls.append({"conversation_id": conversation_id, "expected_model": expected_model, **kwargs})
        return _attestation(AttestationStatus.RUNTIME_ATTESTED, observed=MODEL)

    monkeypatch.setattr(agy_backend, "attest_conversation_model", fake_attest)
    adapter = FakeAdapter(result=_agy_result(conversation_id=CONVERSATION_ID))
    res = _backend(adapter, conversations_dir=Path("conversations"),
                   known_model_lines=frozenset({"gemini-4-hydrogen"})).dispatch(_request())
    assert res.status is DispatchStatus.OK
    assert res.attestation is AttestationLevel.RUNTIME_ATTESTED and res.observed_model == MODEL
    assert (res.observed_family, res.observed_line) == ("gemini", "gemini-4-hydrogen")
    assert res.session_id == CONVERSATION_ID
    assert res.details["attestation_status"] == AttestationStatus.RUNTIME_ATTESTED
    assert calls == [{"conversation_id": CONVERSATION_ID, "expected_model": MODEL,
                      "conversations_dir": Path("conversations"),
                      "known_model_lines": frozenset({"gemini-4-hydrogen"})}]


def test_a_different_model_in_the_conversation_is_a_substitution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agy_backend, "attest_conversation_model",
                        lambda *a, **k: _attestation(AttestationStatus.MODEL_ATTESTATION_MISMATCH,
                                                     observed="gemini-4-argon-high"))
    adapter = FakeAdapter(result=_agy_result(conversation_id=CONVERSATION_ID))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.MODEL_SUBSTITUTED
    assert res.observed_model == "gemini-4-argon-high"
    assert res.observed_line == "gemini-4-argon"
    assert res.attestation is AttestationLevel.REQUESTED_ONLY


def test_an_unreadable_conversation_database_stays_requested_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agy_backend, "attest_conversation_model",
                        lambda *a, **k: _attestation(AttestationStatus.MODEL_ATTESTATION_DATABASE_UNAVAILABLE))
    adapter = FakeAdapter(result=_agy_result(conversation_id=CONVERSATION_ID,
                                             observed_model="gemini-4-hydrogen-medium"))
    res = _backend(adapter).dispatch(_request())
    assert res.status is DispatchStatus.OK and res.attestation is AttestationLevel.REQUESTED_ONLY
    assert res.observed_model == "gemini-4-hydrogen-medium"
    assert res.details["attestation_status"] == AttestationStatus.MODEL_ATTESTATION_DATABASE_UNAVAILABLE


def test_no_conversation_id_means_no_attestation(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: Any, **_k: Any) -> AttestationResult:
        raise AssertionError("attestation must not run without a conversation id")

    monkeypatch.setattr(agy_backend, "attest_conversation_model", fail)
    res = _backend(FakeAdapter(result=_agy_result())).dispatch(_request())
    assert res.status is DispatchStatus.OK and res.attestation is AttestationLevel.REQUESTED_ONLY
    assert res.details["attestation_status"] is None


def test_an_attestation_error_does_not_fail_the_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> AttestationResult:
        raise RuntimeError("database gone")

    monkeypatch.setattr(agy_backend, "attest_conversation_model", boom)
    res = _backend(FakeAdapter(result=_agy_result(conversation_id=CONVERSATION_ID))).dispatch(_request())
    assert res.status is DispatchStatus.OK and res.attestation is AttestationLevel.REQUESTED_ONLY


def test_attestation_uses_the_catalogue_model_lines_when_none_are_injected(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import model_catalog

    seen: list[Any] = []

    def attest(*_a: Any, **kwargs: Any) -> AttestationResult:
        seen.append(kwargs.get("known_model_lines"))
        raise RuntimeError("stop here")

    monkeypatch.setattr(model_catalog, "known_model_lines", lambda _db: frozenset({"gemini-4-neon"}))
    monkeypatch.setattr(agy_backend, "attest_conversation_model", attest)
    backend = agy_backend.AgyBackend(adapter=FakeAdapter(result=_agy_result(conversation_id=CONVERSATION_ID)))
    backend.dispatch(_request())
    assert seen == [frozenset({"gemini-4-neon"})]


def test_family_and_line_are_read_from_the_attested_slug_not_the_display_name() -> None:
    """``_family_and_line`` is fed the attested slug (agy's drifted display names never reach it); a display name is
    unknown, never guessed, so the dispatcher's line check fails closed instead of accepting a drifted name."""
    assert agy_backend._family_and_line("gemini-4-hydrogen-medium") == ("gemini", "gemini-4-hydrogen")
    assert agy_backend._family_and_line("Gemini Hydrogen (Medium)") == (UNKNOWN_FAMILY, "")


# --- discovery ----------------------------------------------------------------------------------------

def test_discover_reports_the_executable_and_its_version(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")
    seen: list[list[str]] = []

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="agy 1.2.3\n", stderr="")

    discovery = _backend(FakeAdapter(executable=exe), version_runner=version_runner).discover()
    assert discovery.backend == "agy" and discovery.installed
    assert discovery.executable == exe and discovery.version == "agy 1.2.3"
    assert discovery.logged_in is None and discovery.plan is None and discovery.notes == ()
    assert seen == [[str(exe), "--version"]]


def test_discover_without_an_executable_is_not_installed() -> None:
    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise AssertionError("no version probe without an executable")

    discovery = _backend(FakeAdapter(executable=None), version_runner=version_runner).discover()
    assert not discovery.installed and discovery.executable is None and discovery.version is None
    assert discovery.notes


def test_a_failing_version_probe_is_a_note_not_an_error(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, 10)

    discovery = _backend(FakeAdapter(executable=exe), version_runner=version_runner).discover()
    assert discovery.installed and discovery.version is None and discovery.notes


def test_discover_never_raises() -> None:
    class Broken(FakeAdapter):
        def discover_executable(self) -> Path | None:
            raise OSError("cannot look")

    discovery = _backend(Broken()).discover()
    assert not discovery.installed and discovery.notes


# --- models and quota ---------------------------------------------------------------------------------

def test_list_models_from_the_catalogue_listing(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")
    seen: list[list[str]] = []

    def models_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=LISTING, stderr="")

    models = _backend(FakeAdapter(executable=exe), models_runner=models_runner).list_models()
    assert [m.ref for m in models] == ["agy:gemini-4-argon-medium", "agy:gemini-4-hydrogen-high"]
    assert [m.provider_model_id for m in models] == ["gemini-4-argon-medium", "gemini-4-hydrogen-high"]
    assert [m.family for m in models] == ["gemini", "gemini"]
    assert [m.line for m in models] == ["gemini-4-argon", "gemini-4-hydrogen"]
    assert [m.effort for m in models] == ["medium", "high"]
    assert {m.quota_pool for m in models} == {"Gemini Models"}
    assert seen == [[str(exe), "models"]]


def test_list_models_is_empty_when_the_listing_fails(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")

    def models_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="boom")

    assert _backend(FakeAdapter(executable=exe), models_runner=models_runner).list_models() == []
    assert _backend(FakeAdapter(executable=None)).list_models() == []


def test_read_quota_reports_every_group() -> None:
    backend = _backend(FakeAdapter(), quota_reader=lambda: {"Gemini Models": 42.5, "Gemini 4 Argon": 10.0})
    readings = backend.read_quota()
    assert [(r.pool, r.percent_left, r.source) for r in readings] == [
        ("Gemini 4 Argon", 10.0, "agy /usage"),
        ("Gemini Models", 42.5, "agy /usage"),
    ]
    assert all(r.is_known for r in readings)


@pytest.mark.parametrize("reader", [lambda: None, lambda: {}, _raise_oserror])
def test_read_quota_unknown(reader: Any) -> None:
    readings = _backend(FakeAdapter(), quota_reader=reader).read_quota()
    assert len(readings) == 1
    assert readings[0].pool == "Gemini Models" and not readings[0].is_known
    assert readings[0].source == "agy /usage"


def test_observed_family_and_line_fail_closed() -> None:
    assert agy_backend._family_and_line(None) == ("unknown", "")
    assert agy_backend._family_and_line("not a ref!") == ("unknown", "")
    assert agy_backend._family_and_line("claude-sonnet-5-high") == ("claude", "claude-sonnet-5")
    assert agy_backend.QUOTA_POOLS["claude"] == agy_backend.QUOTA_POOLS["gpt"]



def test_dispatch_reports_web_tool_calls_from_done_events() -> None:
    events = [
        {"event": "step_update", "step_update": {"tool_name": "search_web", "state": "DONE"}},
        {"event": "step_update", "step_update": {"tool_name": "read_url_content", "state": "DONE"}},
        {"event": "step_update", "step_update": {"tool_name": "search_web", "state": "ACTIVE"}},
        {"event": "step_update", "step_update": {"tool_name": "view_file", "state": "DONE"}},
    ]
    backend = _backend(FakeAdapter(result=_agy_result(events=events)))
    assert backend.capabilities.reports_web_tool_calls is True
    res = backend.dispatch(_request())
    assert res.details["web_tool_calls"] == 2


# --- the record of this machine ---------------------------------------------------------------------------------
#
# agy keeps one SQLite file per conversation, and its `gen_metadata` rows carry the model and what the generation cost.
# The protobuf of those rows is encoded here, field by field, so a test never needs a real conversation database.

def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _field_bytes(number: int, payload: bytes) -> bytes:
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload


def _field_varint(number: int, value: int) -> bytes:
    return _varint((number << 3) | 0) + _varint(value)


def _gen_blob(model: str, *, display: str = "A model", usage: dict[int, int] | None = None) -> bytes:
    """One `gen_metadata.data` blob: the model names, and the usage message when the test gives one."""
    body = _field_bytes(19, model.encode()) + _field_bytes(21, display.encode())
    if usage:
        body += _field_bytes(4, b"".join(_field_varint(number, value) for number, value in usage.items()))
    return _field_bytes(1, body)


def _conversation(folder: Path, name: str, blobs: list[bytes], *, changed_at: datetime | None = None,
                  began: datetime | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    with sqlite3.connect(path) as conn:
        if began is not None:
            conn.execute("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB)")
            conn.execute("INSERT INTO trajectory_metadata_blob (id, data) VALUES ('1', ?)",
                         (_field_bytes(2, _field_varint(1, int(began.timestamp()))),))
        conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
        conn.executemany(
            "INSERT INTO gen_metadata (idx, data, size) VALUES (?, ?, ?)",
            [(index, blob, len(blob)) for index, blob in enumerate(blobs)],
        )
        conn.commit()
    if changed_at is not None:
        stamp = changed_at.timestamp()
        path.touch()
        import os

        os.utime(path, (stamp, stamp))
    return path


def test_parse_generation_usage_reads_the_token_counts_the_cli_itself_reports() -> None:
    usage = parse_generation_usage(_gen_blob(MODEL, usage={2: 1200, 3: 340, 5: 900, 9: 120}))

    assert usage is not None
    assert (usage.input_tokens, usage.output_tokens) == (1200, 340)
    assert (usage.cached_input_tokens, usage.thinking_tokens) == (900, 120)
    assert usage.tokens == 1540  # input plus output, thinking already inside the output


def test_parse_generation_usage_answers_none_for_a_blob_without_one() -> None:
    assert parse_generation_usage(b"") is None
    assert parse_generation_usage(b"\x08\x01") is None  # no field 1 at all
    assert parse_generation_usage(_gen_blob(MODEL)) is None  # a record with no usage message
    empty = _field_bytes(1, _field_bytes(19, b"gemini-4-hydrogen") + _field_bytes(4, b""))
    assert parse_generation_usage(empty) is None  # a usage message with no count in it
    # A blob the parser cannot read is "no usage", never an exception: a directory scan must go on.
    assert parse_generation_usage(_field_bytes(1, b"\xff\xff")) is None


def test_the_model_names_and_the_usage_live_in_the_same_blob() -> None:
    blob = _gen_blob(MODEL, display="Gemini 4 Hydrogen (High)", usage={2: 10, 3: 5})
    record = parse_gen_metadata_blob(blob)
    assert (record.backend_model_id, record.display_model_name) == (MODEL, "Gemini 4 Hydrogen (High)")
    assert parse_generation_usage(blob) is not None


def test_local_usage_counts_the_generations_of_a_pool(tmp_path: Path) -> None:
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    # One conversation with two Gemini generations, one with a Claude generation, and one of another vendor.
    _conversation(folder, "11111111-1111-1111-1111-111111111111.db", [
        _gen_blob("gemini-4-hydrogen", usage={2: 1000, 3: 200}),
        _gen_blob("gemini-4-neon", usage={2: 500, 3: 100}),
    ], changed_at=moment - timedelta(minutes=10))
    _conversation(folder, "22222222-2222-2222-2222-222222222222.db", [
        _gen_blob("claude-sonnet-5", usage={2: 70, 3: 30}),
        _gen_blob("mystery-vendor-9", usage={2: 9999, 3: 9999}),
    ], changed_at=moment - timedelta(minutes=5))
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    usage = {entry.pool: entry for entry in backend.local_usage({
        "Gemini Models": moment - timedelta(hours=5),
        "Claude and GPT models": moment - timedelta(hours=5),
    })}

    assert set(usage) == {"Gemini Models", "Claude and GPT models"}
    gemini = usage["Gemini Models"]
    assert (gemini.tokens, gemini.calls, gemini.sessions) == (1800, 2, 1)
    assert gemini.complete is True and gemini.newest_at is not None
    claude = usage["Claude and GPT models"]
    # The unknown family's generation is skipped, and the file counts as one session of the pool it served.
    assert (claude.tokens, claude.calls, claude.sessions) == (100, 1, 1)


def test_a_conversation_older_than_the_window_is_not_counted(tmp_path: Path) -> None:
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    _conversation(folder, "old.db", [_gen_blob("gemini-4-hydrogen", usage={2: 1000, 3: 200})],
                  changed_at=moment - timedelta(days=2))
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    assert backend.local_usage({"Gemini Models": moment - timedelta(hours=5)}) == []
    # The longer window of the same file does count it, and its own moment is the newest record of the pool.
    week = backend.local_usage({"Gemini Models": moment - timedelta(days=7)})
    assert [(entry.tokens, entry.calls) for entry in week] == [(1200, 1)]


def test_a_conversation_that_goes_on_from_before_the_window_is_left_out(tmp_path: Path) -> None:
    """Its generations carry no time, so last week's tokens would count as this week's and the pool look larger."""
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    blob = _gen_blob("claude-sonnet-5", usage={2: 1000, 3: 200})
    _conversation(folder, "continued.db", [blob], began=moment - timedelta(days=9), changed_at=moment)
    _conversation(folder, "new.db", [blob], began=moment - timedelta(days=1), changed_at=moment)
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    usage = backend.local_usage({"Claude and GPT models": moment - timedelta(days=7)})

    assert [(entry.tokens, entry.sessions, entry.complete) for entry in usage] == [(1200, 1, True)]


def test_old_files_do_not_use_up_the_budget_of_the_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A long history must not make every measurement incomplete: the scan ends at the first file of another time."""
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    blob = _gen_blob("gemini-4-hydrogen", usage={2: 10, 3: 5})
    _conversation(folder, "now.db", [blob], changed_at=moment)
    for index in range(3):
        _conversation(folder, f"old-{index}.db", [blob], changed_at=moment - timedelta(days=40 + index))
    monkeypatch.setattr(agy_backend, "LOCAL_USAGE_MAX_FILES", 1)

    usage = _backend(FakeAdapter(), conversations_dir=folder).local_usage({"Gemini Models": moment - timedelta(days=7)})

    assert [(entry.calls, entry.complete) for entry in usage] == [(1, True)]


def test_a_file_that_is_not_a_conversation_database_is_skipped(tmp_path: Path) -> None:
    folder = tmp_path / "conversations"
    folder.mkdir(parents=True)
    (folder / "broken.db").write_text("not a database", encoding="utf-8")
    moment = datetime.now(timezone.utc)
    _conversation(folder, "good.db", [_gen_blob("gemini-4-hydrogen", usage={2: 10, 3: 5})], changed_at=moment)
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    usage = backend.local_usage({"Gemini Models": moment - timedelta(hours=1)})

    assert [(entry.tokens, entry.calls) for entry in usage] == [(15, 1)]


def test_the_scan_stops_at_its_budget_and_says_it_is_incomplete(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    _conversation(folder, "newer.db", [_gen_blob("gemini-4-hydrogen", usage={2: 10, 3: 5})], changed_at=moment)
    _conversation(folder, "older.db", [_gen_blob("gemini-4-hydrogen", usage={2: 10, 3: 5})],
                  changed_at=moment - timedelta(minutes=1))
    monkeypatch.setattr(agy_backend, "LOCAL_USAGE_MAX_FILES", 1)
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    usage = backend.local_usage({"Gemini Models": moment - timedelta(hours=1)})

    # The newest file was read, the scan stopped after one file, and the reading says so instead of guessing.
    assert [(entry.calls, entry.sessions, entry.complete) for entry in usage] == [(1, 1, False)]


def test_a_pool_with_no_window_is_not_counted(tmp_path: Path) -> None:
    folder = tmp_path / "conversations"
    moment = datetime.now(timezone.utc)
    _conversation(folder, "conv.db", [_gen_blob("gemini-4-hydrogen", usage={2: 10, 3: 5})], changed_at=moment)
    backend = _backend(FakeAdapter(), conversations_dir=folder)

    assert backend.local_usage({"Claude and GPT models": moment - timedelta(hours=1)}) == []
    assert backend.local_usage({}) == []


def test_discover_reports_the_login_the_quota_read_proved(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")
    reads: list[int] = []

    def quota_reader() -> list[Any]:
        reads.append(1)
        return [agy_backend.model_quota.QuotaWindow(pool="Gemini Models", window="5h", percent_left=71.0)]

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="agy 1.2.3\n", stderr="")

    asked: list[Any] = []
    backend = _backend(FakeAdapter(executable=exe), quota_reader=quota_reader, version_runner=version_runner,
                       plan_reader=lambda executable: asked.append(executable) or "Google AI Pro")

    discovery = backend.discover()
    readings = backend.read_quota()

    assert discovery.logged_in is True  # a `/usage` read only succeeds for an account the CLI is signed in to
    assert discovery.plan == "Google AI Pro" and asked == [exe]  # ADR 0026 §3: agy's own protocol server names it
    assert [reading.percent_left for reading in readings] == [71.0]
    assert len(reads) == 1  # the discovery and the snapshot's own quota read asked the CLI once


def test_an_unreadable_quota_leaves_the_login_unknown(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")

    def quota_reader() -> None:
        return None

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="agy 1.2.3\n", stderr="")

    def plan_reader(executable: Path) -> str:
        raise AssertionError("an account that may not be signed in is not asked for its plan")

    backend = _backend(FakeAdapter(executable=exe), quota_reader=quota_reader, version_runner=version_runner,
                       plan_reader=plan_reader)

    assert backend.discover().logged_in is None
    assert backend.read_quota()[0].percent_left is None


def test_the_version_check_does_not_read_the_quota(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_text("fake", encoding="utf-8")
    reads: list[int] = []

    def quota_reader() -> Any:
        reads.append(1)
        raise AssertionError("the version check reads no quota")

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="agy 1.2.3\n", stderr="")

    backend = _backend(FakeAdapter(executable=exe), quota_reader=quota_reader, version_runner=version_runner)

    assert backend.read_version() == "agy 1.2.3"
    assert reads == []
