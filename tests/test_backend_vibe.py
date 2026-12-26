"""Tests for the Mistral Vibe backend (ADR 0011, phase 2 step 3).

Uses fakes and real Vibe 3.1.0 fixtures only; never starts the real vibe executable.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from agi_maestro import paths
from agi_maestro.backends.base import (
    AttestationLevel,
    DispatchRequest,
    DispatchStatus,
    QuotaReading,
    UNKNOWN_FAMILY,
    WriteMode,
)
from agi_maestro.backends.vibe import VibeBackend, _extract_json_output, vibe_line

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "vibe"


def _load_fixture_text(name: str) -> str:
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")


def _load_fixture_json(name: str) -> Any:
    return json.loads(_load_fixture_text(name))


def _flag_value(cmd: list[str], flag: str) -> str:
    idx = cmd.index(flag)
    return cmd[idx + 1]


def _make_fixture_runner(
    *,
    returncode: int = 0,
    stdout_override: str | None = None,
    stderr: str = "Reading API keys from the system keyring\n",
    export_override: dict[str, Any] | None = None,
    meta_override: dict[str, Any] | None = None,
    write_export: bool = True,
    write_meta: bool = True,
    captured: dict[str, Any] | None = None,
):
    """Build a fake subprocess runner that writes Vibe fixture files into --output-dir."""

    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if captured is not None:
            captured["cmd"] = list(cmd)
            captured["kwargs"] = dict(kwargs)
            if "--prompt-file" in cmd:
                prompt_path = Path(_flag_value(cmd, "--prompt-file"))
                captured["prompt_path"] = prompt_path
                captured["prompt_text"] = prompt_path.read_text(encoding="utf-8")
                captured["temp_dir"] = prompt_path.parent
        if "--output-dir" in cmd:
            out_dir = Path(_flag_value(cmd, "--output-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            if write_export:
                export_data = _load_fixture_json("export.json") if export_override is None else export_override
                (out_dir / "export.json").write_text(json.dumps(export_data), encoding="utf-8")
            if write_meta:
                meta_dir = out_dir / "session"
                meta_dir.mkdir(parents=True, exist_ok=True)
                meta_data = _load_fixture_json("meta.json") if meta_override is None else meta_override
                (meta_dir / "meta.json").write_text(json.dumps(meta_data), encoding="utf-8")
        stdout = _load_fixture_text("stdout.json") if stdout_override is None else stdout_override
        return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr=stderr)

    return runner


def _make_backend(tmp_path: Path, runner: Any, *, executable: Path | str | None = Path("/fake/vibe")) -> VibeBackend:
    return VibeBackend(
        executable=executable,
        runner=runner,
        vibe_home=tmp_path / "vibe-home",
        model_cache_path=tmp_path / "cache" / "vibe-models.json",
        default_timeout_seconds=300,
        max_turns=5,
        max_price_usd=0.2,
    )


def test_capabilities_and_quota(tmp_path: Path) -> None:
    backend = _make_backend(tmp_path, _make_fixture_runner())
    caps = backend.capabilities
    assert backend.name == "vibe"
    assert caps.read_only_mode is True
    assert caps.native_schema_output is False
    assert caps.read_only_search is False
    assert caps.attestation is AttestationLevel.CLI_STREAM
    assert caps.session_resume is True
    assert caps.web_access is False  # headless Vibe offers no web tool (see _CAPABILITIES)
    assert caps.reports_cost is True
    assert caps.write_mode is WriteMode.FILE_TOOLS  # file tools only, confined to --workdir (ADR 0012 §2)
    assert backend.read_quota() == [QuotaReading.no_reader("Mistral API", source="vibe")]


def test_discover_installed_and_version_outcomes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def ok_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert cmd == [str(Path("/fake/vibe")), "--version"]
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="vibe 3.1.0\n", stderr="")

    disc = _make_backend(tmp_path, ok_runner).discover()
    assert disc.backend == "vibe"
    assert disc.installed is True
    assert disc.executable == Path("/fake/vibe")
    assert disc.version == "vibe 3.1.0"
    assert disc.logged_in is None
    assert disc.plan is None
    assert disc.notes == ()

    def timeout_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

    disc_timeout = _make_backend(tmp_path, timeout_runner).discover()
    assert disc_timeout.installed is True
    assert disc_timeout.version is None
    assert any("timed out" in n for n in disc_timeout.notes)

    monkeypatch.setattr("shutil.which", lambda _name: None)
    disc_missing = _make_backend(tmp_path, ok_runner, executable=None).discover()
    assert disc_missing.installed is False
    assert disc_missing.executable is None
    assert disc_missing.version is None


def test_read_only_command_line_and_success_from_real_fixtures(tmp_path: Path) -> None:
    captured: dict[str, Any] = {}
    runner = _make_fixture_runner(captured=captured)
    backend = _make_backend(tmp_path, runner)
    work_dir = tmp_path / "repo"
    work_dir.mkdir()

    result = backend.dispatch(
        DispatchRequest(
            prompt="Read hello.txt",
            model_ref="vibe:deepseek-v4-flash",
            cwd=work_dir,
            read_only=True,
            timeout_seconds=120,
            resume_session_id="sess-prev-1",
        )
    )

    cmd = captured["cmd"]
    prompt_file = _flag_value(cmd, "--prompt-file")
    out_dir = _flag_value(cmd, "--output-dir")
    assert cmd == [
        str(Path("/fake/vibe")),
        "--prompt-file",
        prompt_file,
        "--output",
        "json",
        "--workdir",
        str(work_dir.resolve()),
        "--model",
        "deepseek-v4-flash",
        "--max-turns",
        "5",
        "--max-price",
        "0.2",
        "--time-limit",
        "120",
        "--output-dir",
        out_dir,
        "--enabled-tools",
        "read_file",
        "--resume",
        "sess-prev-1",
    ]
    assert captured["kwargs"]["timeout"] == 180  # 120s + 60s grace
    assert captured["prompt_text"] == "Read hello.txt"
    assert "--auto-approve" not in cmd  # a read run never needs it

    # Temp directory must be removed after dispatch returns
    assert not captured["temp_dir"].exists()

    assert result.status is DispatchStatus.OK
    assert result.ok is True
    assert result.requested_model == "vibe:deepseek-v4-flash"
    assert result.observed_model == "deepseek-v4-1-flash-1017"
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert result.text == '{"answer": 42}'
    assert result.structured_output is None  # json_schema was not requested
    assert result.input_tokens == 23222
    assert result.output_tokens == 232
    assert result.thinking_tokens == 0
    assert result.cost_usd == pytest.approx(0.002406984)
    assert result.duration_seconds == pytest.approx(12.892812)
    assert result.session_id == "e35847b4-eb38-e5a9-b534-1232aed11769"
    assert result.exit_code == 0
    assert result.details == {
        "outcome": "finished",
        "stop_reason": None,
        "steps": 3,
        "cached_input_tokens": 16512,
    }
    # Cache file must have been populated from export.json config.models
    cache_path = tmp_path / "cache" / "vibe-models.json"
    assert cache_path.is_file()
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert "mistral-medium-3.5" in cached
    assert "deepseek-v4-flash" in cached


@pytest.mark.parametrize(
    ("raw_text", "expected"),
    [
        ('{"answer": 42}', {"answer": 42}),
        ('Here is your answer:\n```json\n{"answer": 42}\n```\nThanks!', {"answer": 42}),
        ('First:\n```JSON\n{"first": 1}\n```\nSecond:\n```json\n{"second": 2}\n```', {"first": 1}),
        ('Sure, the JSON is {"answer": 42, "nested": {"ok": true}} as requested.', {"answer": 42, "nested": {"ok": True}}),
        ("No JSON anywhere in this response.", None),
        ("Malformed {not: valid json}", None),
    ],
)
def test_json_extraction_variants(raw_text: str, expected: Any) -> None:
    assert _extract_json_output(raw_text) == expected


def test_dispatch_with_json_schema_appends_envelope_and_keeps_ok_on_parse_failure(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"answer": {"type": "integer"}}, "required": ["answer"]}

    captured: dict[str, Any] = {}
    backend = _make_backend(tmp_path, _make_fixture_runner(captured=captured))
    res_ok = backend.dispatch(
        DispatchRequest(prompt="Read hello.txt", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path, json_schema=schema)
    )
    assert '"answer"' in captured["prompt_text"]
    assert res_ok.status is DispatchStatus.OK
    assert res_ok.structured_output == {"answer": 42}

    non_json_stdout = json.dumps(
        [{"role": "assistant", "content": [{"type": "text", "text": "Sorry, I could not format JSON."}]}]
    )
    backend_bad = _make_backend(tmp_path, _make_fixture_runner(stdout_override=non_json_stdout))
    res_unparsed = backend_bad.dispatch(
        DispatchRequest(prompt="Read hello.txt", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path, json_schema=schema)
    )
    assert res_unparsed.status is DispatchStatus.OK
    assert res_unparsed.structured_output is None


def test_silent_model_substitution_via_stderr_and_meta(tmp_path: Path) -> None:
    stderr_sub = "Reading API keys from the system keyring\nModel 'deepseek-v4-flash' is not available - running 'mistral-vibe-cli-latest'\n"
    backend_stderr = _make_backend(tmp_path, _make_fixture_runner(stderr=stderr_sub))
    res_stderr = backend_stderr.dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path)
    )
    assert res_stderr.status is DispatchStatus.MODEL_SUBSTITUTED
    assert res_stderr.attestation is AttestationLevel.REQUESTED_ONLY

    meta_swapped = _load_fixture_json("meta.json")
    meta_swapped["config"]["model_name"] = "mistral-vibe-cli-latest"
    backend_meta = _make_backend(tmp_path, _make_fixture_runner(meta_override=meta_swapped))
    res_meta = backend_meta.dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path)
    )
    assert res_meta.status is DispatchStatus.MODEL_SUBSTITUTED
    assert res_meta.observed_model == "mistral-vibe-cli-latest"
    assert res_meta.attestation is AttestationLevel.REQUESTED_ONLY


def test_limit_exits_time_limit_and_price_limit(tmp_path: Path) -> None:
    export_time = _load_fixture_json("export.json")
    export_time["outcome"] = "stopped"
    export_time["stop_reason"] = "time_limit"
    export_time["exit_code"] = 3
    res_time = _make_backend(
        tmp_path, _make_fixture_runner(returncode=3, export_override=export_time)
    ).dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res_time.status is DispatchStatus.TIMEOUT
    assert res_time.exit_code == 3
    assert "time limit" in res_time.error_message.lower()

    export_price = _load_fixture_json("export.json")
    export_price["outcome"] = "stopped"
    export_price["stop_reason"] = "max_price_exceeded"
    export_price["exit_code"] = 3
    res_price = _make_backend(
        tmp_path, _make_fixture_runner(returncode=3, export_override=export_price)
    ).dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res_price.status is DispatchStatus.FAILED
    assert res_price.exit_code == 3
    assert "price limit" in res_price.error_message.lower()


def test_missing_executable_returns_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    backend = _make_backend(tmp_path, _make_fixture_runner(), executable=None)
    res = backend.dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is DispatchStatus.UNAVAILABLE


@pytest.mark.parametrize(
    ("stderr_text", "expected_status"),
    [
        ("Reading API keys from the system keyring\nHTTP 401 Unauthorized: invalid API key sk-1234567890abcdef", DispatchStatus.AUTH_REQUIRED),
        ("Error: Missing API key for provider mistral", DispatchStatus.AUTH_REQUIRED),
        ("HTTP 429 Too Many Requests: rate limit exceeded", DispatchStatus.QUOTA_EXHAUSTED),
        ("Error: insufficient balance / quota exhausted", DispatchStatus.QUOTA_EXHAUSTED),
        ("Reading API keys from the system keyring\nUnhandled internal crash", DispatchStatus.FAILED),
    ],
)
def test_auth_quota_and_stderr_scrubbing(
    tmp_path: Path, stderr_text: str, expected_status: DispatchStatus
) -> None:
    export_err = _load_fixture_json("export.json")
    export_err["outcome"] = "error"
    res = _make_backend(
        tmp_path,
        _make_fixture_runner(returncode=1, stderr=stderr_text, export_override=export_err),
    ).dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is expected_status
    assert "sk-1234567890abcdef" not in res.stderr_tail


def test_subprocess_timeout_removes_temp_dir(tmp_path: Path) -> None:
    seen_temp_dirs: list[Path] = []

    def hanging_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_temp_dirs.append(Path(_flag_value(cmd, "--prompt-file")).parent)
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"], stderr="still running")

    res = _make_backend(tmp_path, hanging_runner).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path, timeout_seconds=10)
    )
    assert res.status is DispatchStatus.TIMEOUT
    assert len(seen_temp_dirs) == 1
    assert not seen_temp_dirs[0].exists()


def test_foreign_refs_are_denied(tmp_path: Path) -> None:
    called = False

    def fail_if_called(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        raise AssertionError("runner must not be invoked on POLICY_DENIED")

    backend = _make_backend(tmp_path, fail_if_called)

    for bad_ref in ("agy:gemini-4-argon-high", "deepseek-v4-flash", "vibe:bad alias", "vibe:x", ""):
        res = backend.dispatch(DispatchRequest(prompt="Hi", model_ref=bad_ref, cwd=tmp_path, read_only=True))
        assert res.status is DispatchStatus.POLICY_DENIED, bad_ref

    assert called is False


def test_write_command_enables_exactly_the_file_tools(tmp_path: Path) -> None:
    captured: dict[str, Any] = {}
    backend = _make_backend(tmp_path, _make_fixture_runner(captured=captured))
    work_dir = tmp_path / "repo"
    work_dir.mkdir()

    result = backend.dispatch(
        DispatchRequest(
            prompt="Fix the finding",
            model_ref="vibe:deepseek-v4-flash",
            cwd=work_dir,
            read_only=False,
            timeout_seconds=120,
        )
    )

    cmd = captured["cmd"]
    prompt_file = _flag_value(cmd, "--prompt-file")
    out_dir = _flag_value(cmd, "--output-dir")
    assert cmd == [
        str(Path("/fake/vibe")),
        "--prompt-file",
        prompt_file,
        "--output",
        "json",
        "--workdir",
        str(work_dir.resolve()),
        "--model",
        "deepseek-v4-flash",
        "--max-turns",
        "5",
        "--max-price",
        "0.2",
        "--time-limit",
        "120",
        "--output-dir",
        out_dir,
        "--auto-approve",
        "--enabled-tools",
        "read_file",
        "--enabled-tools",
        "grep",
        "--enabled-tools",
        "write_file",
        "--enabled-tools",
        "edit",
    ]
    # Exactly the four file tools: no shell, web, MCP or subagent tool is ever enabled (ADR 0012 §2).
    tools = [cmd[index + 1] for index, arg in enumerate(cmd) if arg == "--enabled-tools"]
    assert tools == ["read_file", "grep", "write_file", "edit"]
    for forbidden in ("bash", "powershell", "git_bash", "web_search", "web_fetch", "task", "skill"):
        assert forbidden not in tools
        assert forbidden not in cmd
    assert captured["kwargs"]["cwd"] == str(work_dir.resolve())
    assert captured["kwargs"]["timeout"] == 180  # 120s + 60s grace
    assert captured["prompt_text"] == "Fix the finding"

    # The same parsing as a read dispatch: text, attestation from the stream, cost.
    assert result.status is DispatchStatus.OK
    assert result.requested_model == "vibe:deepseek-v4-flash"
    assert result.observed_model == "deepseek-v4-1-flash-1017"
    assert result.attestation is AttestationLevel.CLI_STREAM
    assert result.text == '{"answer": 42}'
    assert result.cost_usd == pytest.approx(0.002406984)
    assert result.session_id == "e35847b4-eb38-e5a9-b534-1232aed11769"


def test_write_dispatch_parses_structured_output_like_a_read(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"answer": {"type": "integer"}}, "required": ["answer"]}
    captured: dict[str, Any] = {}
    backend = _make_backend(tmp_path, _make_fixture_runner(captured=captured))

    res = backend.dispatch(
        DispatchRequest(
            prompt="Fix the finding",
            model_ref="vibe:deepseek-v4-flash",
            cwd=tmp_path,
            read_only=False,
            json_schema=schema,
        )
    )

    assert '"answer"' in captured["prompt_text"]
    assert res.status is DispatchStatus.OK
    assert res.structured_output == {"answer": 42}
    assert res.attestation is AttestationLevel.CLI_STREAM


def test_list_models_from_config_toml_and_cache(tmp_path: Path) -> None:
    vibe_home = tmp_path / "vibe-home"
    vibe_home.mkdir()
    (vibe_home / "config.toml").write_text(
        """
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash"
thinking = "high"
input_price = 0.3
output_price = 1.2

[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash-max"
thinking = "max"
input_price = 0.3
output_price = 1.2

[[models]]
name = "mystery-vendor-9"
provider = "other"
alias = "mystery-9"
thinking = "low"

[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "Invalid Alias!"
""",
        encoding="utf-8",
    )

    cache_path = tmp_path / "cache" / "vibe-models.json"
    cache_path.parent.mkdir(parents=True)
    export_models = _load_fixture_json("export.json")["config"]["models"]
    cache_path.write_text(json.dumps(export_models), encoding="utf-8")

    backend = VibeBackend(
        executable=Path("/fake/vibe"),
        runner=_make_fixture_runner(),
        vibe_home=vibe_home,
        model_cache_path=cache_path,
    )
    models = {m.ref: m for m in backend.list_models()}

    # Invalid alias skipped
    assert "vibe:Invalid Alias!" not in models

    # DeepSeek aliases share ONE line (provider model id) and family "deepseek"
    ds_high = models["vibe:deepseek-v4-flash"]
    ds_max = models["vibe:deepseek-v4-flash-max"]
    assert ds_high.family == "deepseek"
    assert ds_max.family == "deepseek"
    assert ds_high.line == ds_max.line == "deepseek-v4-1-flash-1017"
    assert ds_high.effort == "high"
    assert ds_max.effort == "max"
    assert ds_high.context_tokens == 1000000
    assert ds_high.price_usd_per_mtok_in == pytest.approx(0.3)
    assert ds_high.price_usd_per_mtok_out == pytest.approx(1.2)

    # GLM and Mistral from cache
    assert models["vibe:glm-5-3"].family == "glm"
    assert models["vibe:glm-5-3"].line == "glm-5-3"  # the zai- hosting prefix is not part of the line
    assert {m.quota_pool for m in models.values()} == {"Mistral API"}
    assert models["vibe:zai-glm-5-3-flash"].family == "glm"
    assert models["vibe:mistral-medium-3.5"].family == "mistral"
    assert models["vibe:mistral-large-4-0-3"].family == "mistral"

    # Unknown family
    assert models["vibe:mystery-9"].family == UNKNOWN_FAMILY
    assert models["vibe:mystery-9"].line == "mystery-vendor-9"


def _merged_backend(tmp_path: Path, *, config_text: str = "", cache_entries: Any = None,
                    runner: Any = None) -> VibeBackend:
    """A backend whose merged list is the given ``config.toml`` against the given cached built-in list."""
    vibe_home = tmp_path / "vibe-home"
    vibe_home.mkdir(exist_ok=True)
    (vibe_home / "config.toml").write_text(config_text, encoding="utf-8")
    cache_path = tmp_path / "cache" / "vibe-models.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if cache_entries is not None:
        cache_path.write_text(json.dumps(cache_entries), encoding="utf-8")

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="vibe 3.2.7\n", stderr="")

    return VibeBackend(
        executable=Path("/fake/vibe"),
        runner=runner or version_runner,
        vibe_home=vibe_home,
        model_cache_path=cache_path,
    )


def test_the_builtin_alias_of_a_configured_model_is_listed_once(tmp_path: Path) -> None:
    """vibe 3.2.7 lists the owner's models twice: its built-in alias is the provider id, the owner's alias is theirs.

    One model, one ref: the user's alias is kept (that is the ref that dispatches through the owner's configuration),
    the built-in alias is left out with a note. Same provider model at another thinking stays a model of its own.
    """
    backend = _merged_backend(
        tmp_path,
        config_text=_load_fixture_text("config_3_2_7.toml"),
        cache_entries=_load_fixture_json("models_3_2_7.json"),
    )

    models = {m.ref: m for m in backend.list_models()}

    assert set(models) == {
        "vibe:deepseek-v4-flash",          # the owner's alias of the built-in deepseek-v4-1-flash-1017
        "vibe:deepseek-v4-flash-max",      # the same provider model at thinking max: a model of its own
        "vibe:glm-5-3",                    # the owner's alias of the built-in zai-glm-5-3
        "vibe:mistral-large-4-0",
        "vibe:mistral-5-0-flash",
        "vibe:mistral-5-0-nano",
    }
    assert "vibe:deepseek-v4-1-flash-1017" not in models
    assert "vibe:zai-glm-5-3" not in models

    # The kept refs are the owner's entries, and they still name the provider model the built-in alias named.
    flash = models["vibe:deepseek-v4-flash"]
    assert (flash.provider_model_id, flash.effort, flash.family) == ("deepseek-v4-1-flash-1017", "high", "deepseek")
    assert flash.line == models["vibe:deepseek-v4-flash-max"].line == "deepseek-v4-1-flash-1017"
    assert models["vibe:deepseek-v4-flash-max"].effort == "max"
    assert models["vibe:glm-5-3"].provider_model_id == "zai-glm-5-3"

    # The owner reads why the built-in entries are not there (the discovery notes, `agimaestro agents`).
    notes = backend.discover().notes
    assert any("deepseek-v4-1-flash-1017" in note and "deepseek-v4-flash" in note for note in notes)
    assert any("zai-glm-5-3" in note and "glm-5-3" in note for note in notes)
    assert all("only yours is listed" in note for note in notes)


def test_a_different_thinking_keeps_the_builtin_alias_as_a_model_of_its_own(tmp_path: Path) -> None:
    """Same provider id, another ``thinking``: not a duplicate, so both refs stay (``deepseek-v4-flash-max``)."""
    backend = _merged_backend(
        tmp_path,
        config_text="""
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash-max"
thinking = "max"
""",
        cache_entries=_load_fixture_json("models_3_2_7.json"),
    )

    models = {m.ref: m for m in backend.list_models()}

    assert models["vibe:deepseek-v4-1-flash-1017"].effort == "high"
    assert models["vibe:deepseek-v4-flash-max"].effort == "max"
    assert models["vibe:deepseek-v4-1-flash-1017"].provider_model_id == "deepseek-v4-1-flash-1017"
    assert models["vibe:deepseek-v4-flash-max"].provider_model_id == "deepseek-v4-1-flash-1017"
    assert backend.discover().notes == ()


def test_two_user_aliases_of_one_model_list_the_first_and_note_the_other(tmp_path: Path) -> None:
    """Two of the owner's own aliases for one model and effort: the first in file order is kept, the other is noted."""
    backend = _merged_backend(
        tmp_path,
        config_text="""
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "ds-flash"
thinking = "high"

[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash"
thinking = "high"

[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash-max"
thinking = "max"
""",
    )

    assert [m.ref for m in backend.list_models()] == ["vibe:deepseek-v4-flash-max", "vibe:ds-flash"]
    notes = backend.discover().notes
    assert len(notes) == 1
    assert "alias 'deepseek-v4-flash' is the same model as 'ds-flash'" in notes[0]
    assert "only 'ds-flash' is listed" in notes[0]


def test_an_unusable_user_alias_does_not_hide_the_builtin_entry(tmp_path: Path) -> None:
    """An alias ``list_models`` cannot list never displaces the built-in ref that still works."""
    backend = _merged_backend(
        tmp_path,
        config_text="""
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "Invalid Alias!"
thinking = "high"
""",
        cache_entries={
            "deepseek-v4-1-flash-1017": {
                "name": "deepseek-v4-1-flash-1017", "provider": "mistral",
                "alias": "deepseek-v4-1-flash-1017", "thinking": "high",
            },
        },
    )

    assert [m.ref for m in backend.list_models()] == ["vibe:deepseek-v4-1-flash-1017"]
    assert backend.discover().notes == ()


def test_the_listed_alias_dispatches_the_provider_model_the_builtin_named(tmp_path: Path) -> None:
    """The kept ref is the owner's alias, and vibe resolves it to the provider model the built-in alias named.

    A routing table that still names the built-in ref is not left without an expected model either: the merge that
    stops listing it does not forget which model it names, so the attestation stays ``CLI_STREAM``.
    """
    captured: dict[str, Any] = {}
    backend = _merged_backend(
        tmp_path,
        config_text="""
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash"
thinking = "high"
""",
        cache_entries={
            "deepseek-v4-1-flash-1017": {
                "name": "deepseek-v4-1-flash-1017", "provider": "mistral",
                "alias": "deepseek-v4-1-flash-1017", "thinking": "high",
            },
        },
        runner=_make_fixture_runner(captured=captured),
    )

    assert "vibe:deepseek-v4-1-flash-1017" not in {m.ref for m in backend.list_models()}
    assert backend._expected_provider_id("deepseek-v4-1-flash-1017", {}) == "deepseek-v4-1-flash-1017"

    result = backend.dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))

    assert _flag_value(captured["cmd"], "--model") == "deepseek-v4-flash"
    assert result.status is DispatchStatus.OK
    assert result.observed_model == "deepseek-v4-1-flash-1017"
    assert result.attestation is AttestationLevel.CLI_STREAM


def test_vibe_home_env_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "_is_windows", lambda: False)
    home = tmp_path / "home"
    vh = tmp_path / "vibe-env"
    override = tmp_path / "maestro-vibe"

    assert paths.vibe_home({"HOME": str(home)}) == (home / ".vibe").resolve()
    assert paths.vibe_home({"HOME": str(home), "VIBE_HOME": str(vh)}) == vh.resolve()
    assert (
        paths.vibe_home({"HOME": str(home), "VIBE_HOME": str(vh), "AGI_MAESTRO_VIBE_HOME": str(override)})
        == override.resolve()
    )


def test_no_exception_escapes(tmp_path: Path) -> None:
    def exploding_runner(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise RuntimeError("boom with secret sk-abcdef1234567890")

    bad_home = tmp_path / "bad-home"
    bad_home.mkdir()
    (bad_home / "config.toml").write_text("[[models\nnot valid toml", encoding="utf-8")
    bad_cache = tmp_path / "bad-cache.json"
    bad_cache.write_text("{not json", encoding="utf-8")

    backend = VibeBackend(
        executable=Path("/fake/vibe"),
        runner=exploding_runner,
        vibe_home=bad_home,
        model_cache_path=bad_cache,
    )

    disc = backend.discover()
    assert disc.installed is True
    assert disc.version is None
    assert "sk-abcdef1234567890" not in " ".join(disc.notes)

    assert backend.list_models() == []
    assert backend.read_quota() == [QuotaReading.no_reader("Mistral API", source="vibe")]

    res = backend.dispatch(DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED
    assert "sk-abcdef1234567890" not in res.error_message


def test_observed_identity_comes_from_the_reported_provider_id(tmp_path: Path) -> None:
    res = _make_backend(tmp_path, _make_fixture_runner()).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.ok and res.attestation is AttestationLevel.CLI_STREAM
    assert (res.observed_family, res.observed_line) == ("deepseek", "deepseek-v4-1-flash-1017")
    assert vibe_line("ZAI-GLM-5.3-max") == "glm-5-3"


def test_finished_without_an_answer_is_a_failure(tmp_path: Path) -> None:
    res = _make_backend(tmp_path, _make_fixture_runner(stdout_override="not json")).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED and "without an answer" in res.error_message


def test_limit_stop_with_exit_zero_names_the_limit(tmp_path: Path) -> None:
    export = _load_fixture_json("export.json")
    export["outcome"], export["stop_reason"] = "stopped", "max_turns"
    res = _make_backend(tmp_path, _make_fixture_runner(returncode=0, export_override=export)).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED and "turn limit" in res.error_message


@pytest.mark.parametrize("stderr_text", [
    "Error: insufficient permissions to read the workspace",
    "Error 401 lines into the file",
    "quota of files reached in the workspace",
])
def test_words_that_only_look_like_quota_or_auth_errors_are_plain_failures(tmp_path: Path, stderr_text: str) -> None:
    export = _load_fixture_json("export.json")
    export["outcome"] = "error"
    res = _make_backend(tmp_path, _make_fixture_runner(returncode=1, stderr=stderr_text, export_override=export)).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.status is DispatchStatus.FAILED


def test_mixed_timezone_timestamps_fall_back_to_wall_clock(tmp_path: Path) -> None:
    export = _load_fixture_json("export.json")
    export["started_at"], export["ended_at"] = "2026-11-27T13:57:15", "2026-11-27T13:57:28+00:00"
    res = _make_backend(tmp_path, _make_fixture_runner(export_override=export)).dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path))
    assert res.ok and res.duration_seconds >= 0.0


# --- the built-in catalogue and the account vibe itself cached ------------------------------------------------
#
# A fresh installation has no cache of what vibe reported yet, but vibe keeps its own catalogue and the account facts
# in two cache files of its home directory: the newest entry of each is the current one, and neither costs a model call.

CATALOGUE: dict[str, Any] = {
    "fingerprint-old": {"stored_at_timestamp": 100, "payload": {"models": [
        {"id": "mistral-old-1", "capabilities": {"completion_chat": True, "function_calling": True}}]}},
    "fingerprint-new": {"stored_at_timestamp": 1798144875, "payload": {"models": [
        {"id": "mistral-large-4-0", "label": "Mistral Large 4", "aliases": ["mistral-large-4"], "publisher": "mistral",
         "max_context_length": 1048576,
         "parameters": {"temperature": 1.0, "reasoning": ["low", "medium", "high"], "auto_compact_threshold": 400000},
         "capabilities": {"completion_chat": True, "function_calling": True}},
        {"id": "mistral-5-0-nano", "max_context_length": 262144, "parameters": {"reasoning": ["off"]},
         "capabilities": {"completion_chat": True, "function_calling": True}},
        {"id": "no-tools", "capabilities": {"completion_chat": True, "function_calling": False}},
        {"id": "no-chat", "capabilities": {"completion_chat": False, "function_calling": True}},
        {"id": "", "capabilities": {"completion_chat": True, "function_calling": True}},
        "not a model at all",
    ]}},
}
WHOAMI: dict[str, Any] = {"fp": {"stored_at_timestamp": 1798144875, "payload": {
    "plan_type": "chat", "plan_name": "EDU", "has_paid_vibe_entitlement": True,
    "organization": "Example Organisation", "workspace": "ws-1", "customer": "Example Customer"}}}
ONE_MODEL_CONFIG = """
[[models]]
name = "deepseek-v4-1-flash-1017"
provider = "mistral"
alias = "deepseek-v4-flash"
thinking = "high"
"""


def _vibe_home(tmp_path: Path, *, catalogue: Any = None, whoami: Any = None, config_text: str = "",
               credentials: bool = True) -> Path:
    vibe_home = tmp_path / "vibe-home"
    vibe_home.mkdir(parents=True, exist_ok=True)
    (vibe_home / "config.toml").write_text(config_text, encoding="utf-8")
    if catalogue is not None:
        (vibe_home / "model_catalog_cache.json").write_text(
            catalogue if isinstance(catalogue, str) else json.dumps(catalogue), encoding="utf-8"
        )
    if whoami is not None:
        (vibe_home / "whoami_cache.json").write_text(json.dumps(whoami), encoding="utf-8")
    if credentials:
        (vibe_home / "oidc_tokens.sealed.json").write_text("{}", encoding="utf-8")
    return vibe_home


def _home_backend(tmp_path: Path, vibe_home: Path, *, cache_entries: Any = None) -> VibeBackend:
    cache_path = tmp_path / "cache" / "vibe-models.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if cache_entries is not None:
        cache_path.write_text(json.dumps(cache_entries), encoding="utf-8")

    def version_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="vibe 3.3.0\n", stderr="")

    return VibeBackend(executable=Path("/fake/vibe"), runner=version_runner, vibe_home=vibe_home,
                       model_cache_path=cache_path)


def test_a_fresh_installation_lists_the_built_in_models_of_vibe_s_own_catalogue(tmp_path: Path) -> None:
    backend = _home_backend(tmp_path, _vibe_home(tmp_path, catalogue=CATALOGUE))

    models = {model.ref: model for model in backend.list_models()}

    # The newest entry is the current catalogue, and only a model that answers a chat and calls tools is a candidate.
    assert set(models) == {"vibe:mistral-large-4-0", "vibe:mistral-5-0-nano"}
    large = models["vibe:mistral-large-4-0"]
    assert (large.provider_model_id, large.family, large.line) == ("mistral-large-4-0", "mistral", "mistral-large-4-0")
    assert large.context_tokens == 1048576
    assert large.effort == "high"  # the catalogue's reasoning levels offer high
    nano = models["vibe:mistral-5-0-nano"]
    assert nano.effort is None and nano.context_tokens == 262144  # its levels offer no high reasoning
    assert {model.quota_pool for model in models.values()} == {"Mistral API"}


def test_the_users_alias_of_a_catalogue_model_is_listed_once_and_is_theirs(tmp_path: Path) -> None:
    catalogue = {"fp": {"stored_at_timestamp": 5, "payload": {"models": [
        {"id": "deepseek-v4-1-flash-1017", "max_context_length": 1000000,
         "parameters": {"reasoning": ["high"]},
         "capabilities": {"completion_chat": True, "function_calling": True}}]}}}
    backend = _home_backend(tmp_path, _vibe_home(tmp_path, catalogue=catalogue, config_text=ONE_MODEL_CONFIG))

    models = backend.list_models()

    assert [model.ref for model in models] == ["vibe:deepseek-v4-flash"]
    assert models[0].provider_model_id == "deepseek-v4-1-flash-1017"
    # The merge says which alias it left out, so a reader of the notes knows where the built-in one went.
    notes = backend.discover().notes
    assert any("deepseek-v4-1-flash-1017" in note and "deepseek-v4-flash" in note for note in notes)


def test_our_own_cache_of_what_vibe_reported_wins_over_the_catalogue(tmp_path: Path) -> None:
    cache = {"mistral-large-4-0": {"name": "mistral-large-4-0", "provider": "mistral",
                                   "alias": "mistral-large-4-0", "thinking": "low", "max_context_length": 8192}}
    backend = _home_backend(tmp_path, _vibe_home(tmp_path, catalogue=CATALOGUE), cache_entries=cache)

    models = {model.ref: model for model in backend.list_models()}

    assert models["vibe:mistral-large-4-0"].effort == "low"
    assert models["vibe:mistral-large-4-0"].context_tokens == 8192


@pytest.mark.parametrize("content", [
    "not JSON at all",
    "[]",
    json.dumps({"fp": {"payload": {"models": []}}}),  # no stored_at_timestamp: no entry is the current one
    json.dumps({"fp": {"stored_at_timestamp": "soon", "payload": {"models": []}}}),
    json.dumps({"fp": {"stored_at_timestamp": 5, "payload": "not a document"}}),
    json.dumps({"fp": {"stored_at_timestamp": 5, "payload": {"models": "not a list"}}}),
])
def test_a_catalogue_the_program_does_not_recognise_changes_nothing(tmp_path: Path, content: str) -> None:
    backend = _home_backend(tmp_path, _vibe_home(tmp_path, catalogue=content, config_text=ONE_MODEL_CONFIG))

    models = backend.list_models()

    assert [model.ref for model in models] == ["vibe:deepseek-v4-flash"]


def test_discover_reads_the_plan_and_the_login_from_vibe_s_own_cache(tmp_path: Path) -> None:
    result = _home_backend(tmp_path, _vibe_home(tmp_path, whoami=WHOAMI)).discover()

    assert result.installed is True
    assert result.logged_in is True
    assert result.plan == "EDU"  # plan_name first, plan_type only when it is missing
    # The account's organisation, workspace and customer are in that file and never in what discovery answers.
    assert "Example Organisation" not in repr(result)
    assert "Example Customer" not in repr(result) and "ws-1" not in repr(result)
    assert "EDU" in repr(result)


def test_the_plan_falls_back_to_the_plan_type(tmp_path: Path) -> None:
    whoami = {"fp": {"stored_at_timestamp": 5, "payload": {"plan_type": "chat", "organization": "Example Org"}}}
    result = _home_backend(tmp_path, _vibe_home(tmp_path, whoami=whoami)).discover()

    assert result.plan == "chat"
    assert "Example Org" not in repr(result)


def test_without_a_cached_account_the_login_and_the_plan_stay_unknown(tmp_path: Path) -> None:
    result = _home_backend(tmp_path, _vibe_home(tmp_path)).discover()
    assert (result.logged_in, result.plan) == (None, None)


def test_a_cache_left_behind_by_a_logged_out_cli_is_no_login(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    result = _home_backend(tmp_path, _vibe_home(tmp_path, whoami=WHOAMI, credentials=False)).discover()

    assert result.logged_in is None  # the plan is a fact, a login without credentials is not
    assert result.plan == "EDU"


def test_the_api_key_vibe_reads_is_a_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    vibe_home = _vibe_home(tmp_path, whoami=WHOAMI, credentials=False)
    backend = _home_backend(tmp_path, vibe_home)

    assert backend.discover().logged_in is None
    monkeypatch.setenv("MISTRAL_API_KEY", "sk-from-the-environment")
    assert backend.discover().logged_in is True
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    (vibe_home / ".env").write_text("export MISTRAL_API_KEY='sk-from-the-file'\n", encoding="utf-8")
    assert backend.discover().logged_in is True


# --- the child environment (models-b-3) ------------------------------------------------------------------------------

def test_the_dispatch_env_names_the_vibe_home_the_backend_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-b-3: ``AGI_MAESTRO_VIBE_HOME`` is ours, so the child ``vibe`` is told the same directory too.

    Only this program's own variable diverges (``paths.vibe_home``): a plain ``VIBE_HOME`` is inherited by the child.
    """
    from agi_maestro import paths

    monkeypatch.setenv("AGI_MAESTRO_VIBE_HOME", str(tmp_path / "env-home"))
    captured: dict[str, Any] = {}
    backend = VibeBackend(
        executable=Path("/fake/vibe"),
        runner=_make_fixture_runner(captured=captured),
        model_cache_path=tmp_path / "cache" / "vibe-models.json",
        default_timeout_seconds=300,
        max_turns=5,
        max_price_usd=0.2,
    )

    result = backend.dispatch(
        DispatchRequest(prompt="Hi", model_ref="vibe:deepseek-v4-flash", cwd=tmp_path, read_only=True)
    )

    assert result.status is DispatchStatus.OK
    assert captured["kwargs"]["env"]["VIBE_HOME"] == str(paths.vibe_home())


def test_a_plain_vibe_home_is_inherited_and_an_injected_one_is_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The two other halves: an inherited ``VIBE_HOME`` needs no env of our own, an injected home does."""
    # The suite sets AGI_MAESTRO_VIBE_HOME for every test (tests/conftest.py): this one means an ordinary machine.
    monkeypatch.delenv("AGI_MAESTRO_VIBE_HOME", raising=False)
    monkeypatch.setenv("VIBE_HOME", "C:/Users/me/.vibe")
    backend = VibeBackend(executable=Path("/fake/vibe"), runner=_make_fixture_runner(),
                          model_cache_path=tmp_path / "cache" / "vibe-models.json")
    assert backend._child_env() is None

    injected = VibeBackend(executable=Path("/fake/vibe"), runner=_make_fixture_runner(),
                           vibe_home=tmp_path / "vibe-home")
    assert injected._child_env()["VIBE_HOME"] == str(tmp_path / "vibe-home")
