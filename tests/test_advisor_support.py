"""The advisor capability of every backend (ADR 0013 §2-§3): the exact argv, and the one-shot parser.

Each line was verified against the CLI installed on this machine, so the tests pin the flag order as well as the
flags: a reordering that still "works" is a change to the launch contract and must be deliberate.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.backends.agy import AgyBackend
from agi_maestro.backends.base import (
    AdvisorTurnStatus,
    InstructionsMode,
    McpAttach,
    McpAttachData,
    compose_initial_prompt,
)
from agi_maestro.backends.claude import ClaudeBackend, parse_advisor_one_shot as parse_claude_turn
from agi_maestro.backends.codex import CodexBackend
from agi_maestro.backends.ollama import OllamaBackend
from agi_maestro.backends.vibe import VibeBackend

INSTRUCTIONS = "You are the AGI Maestro advisor."
QUESTION = "What is broken in this repository?"
INSTRUCTIONS_FILE = Path("/tmp/agi-maestro/instructions.md")
MCP = McpAttachData(
    server_name="agi-maestro",
    command="/usr/bin/python3",
    args=("-m", "agi_maestro", "mcp-serve"),
    env={"AGI_MAESTRO_HOME": "/data", "PYTHONPATH": "/src", "AGI_MAESTRO_MCP_TOKEN": "agm_test"},
    config_path=Path("/tmp/agi-maestro/mcp.json"),
)
CODEX_OVERRIDES = [
    "-c", 'mcp_servers.agi-maestro.command="/usr/bin/python3"',
    "-c", 'mcp_servers.agi-maestro.args=["-m", "agi_maestro", "mcp-serve"]',
    "-c", 'mcp_servers.agi-maestro.env={"AGI_MAESTRO_HOME" = "/data", "PYTHONPATH" = "/src", '
          '"AGI_MAESTRO_MCP_TOKEN" = "agm_test"}',
]


def _support(backend: Any) -> Any:
    support = backend.advisor_support()
    assert support is not None, f"{backend.name} must declare advisor support"
    return support


def _interactive(support: Any, executable: str, model: str | None) -> list[str]:
    return support.interactive_command(
        executable=executable,
        model=model,
        instructions_text=INSTRUCTIONS,
        instructions_file=INSTRUCTIONS_FILE,
        mcp=MCP,
        cwd=Path("/work"),
    )


def _one_shot(support: Any, executable: str, model: str | None) -> list[str]:
    return support.one_shot_command(
        executable=executable,
        model=model,
        instructions_text=INSTRUCTIONS,
        instructions_file=INSTRUCTIONS_FILE,
        mcp=MCP,
        cwd=Path("/work"),
        prompt=QUESTION,
    )


# --- claude --------------------------------------------------------------------------------------------------------

def test_claude_interactive_argv() -> None:
    support = _support(ClaudeBackend(executable="/opt/bin/claude"))

    assert support.mcp_attach is McpAttach.FLAG
    assert support.instructions is InstructionsMode.SYSTEM_PROMPT_FLAG
    assert _interactive(support, "/opt/bin/claude", "opus") == [
        "/opt/bin/claude",
        "--model", "opus",
        "--append-system-prompt-file", str(INSTRUCTIONS_FILE),
        "--mcp-config", str(MCP.config_path),
    ]


def test_claude_interactive_keeps_the_users_own_mcp_servers() -> None:
    # `--strict-mcp-config` would drop every server the user configured; `chat` must keep them (ADR 0013 §3).
    support = _support(ClaudeBackend(executable="/opt/bin/claude"))

    assert "--strict-mcp-config" not in _interactive(support, "/opt/bin/claude", "opus")


def test_claude_one_shot_argv() -> None:
    support = _support(ClaudeBackend(executable="/opt/bin/claude"))

    assert _one_shot(support, "/opt/bin/claude", "opus") == [
        "/opt/bin/claude",
        "-p", QUESTION,
        "--output-format", "stream-json",
        "--verbose",
        "--model", "opus",
        "--append-system-prompt-file", str(INSTRUCTIONS_FILE),
        "--mcp-config", str(MCP.config_path),
        "--strict-mcp-config",
        "--setting-sources", "user",  # the hooks of the repository it is asked in never run (ADR 0026 §2)
        "--disallowedTools", "mcp__agi-maestro__agimaestro_permission_prompt",
        "--allowedTools", "Read", "Glob", "Grep", "mcp__agi-maestro",
        "--no-session-persistence",
    ]


def test_claude_without_a_model_or_a_config_omits_those_flags() -> None:
    support = _support(ClaudeBackend(executable="/opt/bin/claude"))
    bare = McpAttachData()

    assert support.interactive_command(
        executable="/opt/bin/claude", model=None, instructions_text=INSTRUCTIONS, instructions_file=None,
        mcp=bare, cwd=Path("/work"),
    ) == ["/opt/bin/claude"]
    assert support.one_shot_command(
        executable="/opt/bin/claude", model=None, instructions_text=INSTRUCTIONS, instructions_file=None,
        mcp=bare, cwd=Path("/work"), prompt=QUESTION,
    ) == [
        "/opt/bin/claude", "-p", QUESTION, "--output-format", "stream-json", "--verbose",
        "--strict-mcp-config", "--setting-sources", "user",
        "--disallowedTools", "mcp__agi-maestro__agimaestro_permission_prompt",
        "--allowedTools", "Read", "Glob", "Grep", "mcp__agi-maestro",
        "--no-session-persistence",
    ]


def test_claude_one_shot_parser_reads_the_answer_the_tool_calls_and_the_cost() -> None:
    stdout = "\n".join([
        json.dumps({"type": "system", "subtype": "init", "model": "claude-opus-4-5-20251101"}),
        json.dumps({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "Let me look at the file."},
            {"type": "tool_use", "name": "Read", "input": {"file_path": "src/app.py"}},
        ]}}),
        json.dumps({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "name": "mcp__agi-maestro__agimaestro_get_status", "input": {}},
        ]}}),
        json.dumps({"type": "result", "subtype": "success", "result": "Two findings.", "total_cost_usd": 0.02}),
    ])

    turn = parse_claude_turn(stdout, "", 0)

    assert turn.status is AdvisorTurnStatus.OK
    assert turn.answer == "Two findings."
    assert turn.tool_calls == (
        {"name": "Read", "input": {"file_path": "src/app.py"}},
        {"name": "mcp__agi-maestro__agimaestro_get_status", "input": {}},
    )
    assert turn.cost_usd == 0.02


def test_claude_one_shot_parser_reports_a_failed_turn() -> None:
    stdout = json.dumps({"type": "result", "subtype": "error_during_execution", "is_error": True,
                         "result": "the model refused"})

    turn = parse_claude_turn(stdout, "", 1)

    assert turn.status is AdvisorTurnStatus.FAILED
    assert "refused" in turn.error


def test_claude_one_shot_parser_reports_a_stream_without_a_result_event() -> None:
    turn = parse_claude_turn("", "not logged in", 1)

    assert turn.status is AdvisorTurnStatus.FAILED
    assert "no result event" in turn.error


# --- codex ---------------------------------------------------------------------------------------------------------

def test_codex_interactive_argv() -> None:
    support = _support(CodexBackend(executable="/opt/bin/codex"))

    assert support.mcp_attach is McpAttach.FLAG
    assert support.instructions is InstructionsMode.INITIAL_PROMPT
    assert _interactive(support, "/opt/bin/codex", "gpt-6-luna") == [
        "/opt/bin/codex", "-m", "gpt-6-luna", *CODEX_OVERRIDES, INSTRUCTIONS,
    ]


def test_codex_one_shot_argv() -> None:
    support = _support(CodexBackend(executable="/opt/bin/codex"))

    assert _one_shot(support, "/opt/bin/codex", "gpt-6-luna") == [
        "/opt/bin/codex", "exec", "-m", "gpt-6-luna", *CODEX_OVERRIDES,
        "--sandbox", "read-only", f"{INSTRUCTIONS}\n\n{QUESTION}",
    ]


def test_codex_overrides_are_toml() -> None:
    # `-c` overrides ~/.codex/config.toml, so the values must be TOML, not JSON: a string, an array and an inline table.
    support = _support(CodexBackend(executable="/opt/bin/codex"))
    argv = _one_shot(support, "/opt/bin/codex", None)

    assert argv[2:4] == ["-c", 'mcp_servers.agi-maestro.command="/usr/bin/python3"']
    assert argv[4:6] == ["-c", 'mcp_servers.agi-maestro.args=["-m", "agi_maestro", "mcp-serve"]']
    assert argv[6] == "-c"
    assert argv[7].startswith('mcp_servers.agi-maestro.env={')
    assert argv[7].endswith("}")


# --- vibe ----------------------------------------------------------------------------------------------------------

def test_vibe_interactive_and_one_shot_argv() -> None:
    support = _support(VibeBackend(executable="/opt/bin/vibe"))

    assert support.mcp_attach is McpAttach.REGISTRATION
    assert support.instructions is InstructionsMode.INITIAL_PROMPT
    # Vibe's --model works in headless mode only: an interactive session uses the user's active model.
    assert _interactive(support, "/opt/bin/vibe", "zai-glm-5-3-flash") == [
        "/opt/bin/vibe", INSTRUCTIONS,
    ]
    assert _one_shot(support, "/opt/bin/vibe", "zai-glm-5-3-flash") == [
        "/opt/bin/vibe", "--model", "zai-glm-5-3-flash", "-p", f"{INSTRUCTIONS}\n\n{QUESTION}",
    ]


def test_vibe_registration_argv() -> None:
    from agi_maestro.backends.vibe import advisor_registration_command

    assert advisor_registration_command("/opt/bin/vibe", "agi-maestro", MCP) == [
        "/opt/bin/vibe", "mcp", "add", "agi-maestro", "--transport", "stdio",
        "--command", "/usr/bin/python3",
        # One token per value: Vibe takes a separate "-m" for an option.
        "--arg=-m", "--arg=agi_maestro", "--arg=mcp-serve",
        "--env=AGI_MAESTRO_HOME=/data", "--env=PYTHONPATH=/src",
        "--env=AGI_MAESTRO_MCP_TOKEN=agm_test",
    ]


# --- agy -----------------------------------------------------------------------------------------------------------

def test_agy_interactive_and_one_shot_argv() -> None:
    support = _support(AgyBackend())

    assert support.mcp_attach is McpAttach.REGISTRATION
    assert support.instructions is InstructionsMode.INITIAL_PROMPT
    assert _interactive(support, "/opt/bin/agy", "gemini-4-neon-high") == [
        "/opt/bin/agy", "-i", INSTRUCTIONS, "--model", "gemini-4-neon-high",
    ]
    assert _one_shot(support, "/opt/bin/agy", "gemini-4-neon-high") == [
        "/opt/bin/agy", "-p", f"{INSTRUCTIONS}\n\n{QUESTION}", "--model", "gemini-4-neon-high",
    ]


def test_agy_registration_puts_the_flags_before_the_name() -> None:
    from agi_maestro.backends.agy import advisor_registration_command

    assert advisor_registration_command("/opt/bin/agy", "agi-maestro", MCP) == [
        "/opt/bin/agy", "mcp", "add",
        "--env", "AGI_MAESTRO_HOME=/data", "--env", "PYTHONPATH=/src",
        "--env", "AGI_MAESTRO_MCP_TOKEN=agm_test",
        "agi-maestro", "--", "/usr/bin/python3", "-m", "agi_maestro", "mcp-serve",
    ]


# --- ollama, and the shared pieces ---------------------------------------------------------------------------------

def test_ollama_has_no_advisor_support() -> None:
    assert OllamaBackend().advisor_support() is None


@pytest.mark.parametrize("backend", [CodexBackend(), VibeBackend(), AgyBackend()])
def test_a_plain_text_cli_answers_with_its_stdout(backend: Any) -> None:
    support = _support(backend)

    turn = support.parse_one_shot("the answer\n", "", 0)
    assert turn.status is AdvisorTurnStatus.OK
    assert turn.answer == "the answer"
    assert turn.tool_calls == ()

    failed = support.parse_one_shot("", "the CLI refused", 2)
    assert failed.status is AdvisorTurnStatus.FAILED
    assert "refused" in failed.error


def test_every_supported_backend_declares_a_parser_and_two_builders() -> None:
    for backend in (ClaudeBackend(), CodexBackend(), VibeBackend(), AgyBackend()):
        support = _support(backend)
        assert callable(support.interactive_command)
        assert callable(support.one_shot_command)
        assert callable(support.parse_one_shot)


def test_a_backend_resolves_its_own_executable() -> None:
    assert ClaudeBackend(executable="/opt/bin/claude").advisor_executable() == Path("/opt/bin/claude")
    assert VibeBackend(executable="/opt/bin/vibe").advisor_executable() == Path("/opt/bin/vibe")
    assert CodexBackend(executable="/opt/bin/codex").advisor_executable() == Path("/opt/bin/codex")


def test_vibe_returns_its_injected_executable_even_when_path_has_none(monkeypatch: pytest.MonkeyPatch) -> None:
    # The base implementation would ask PATH; VibeBackend must return the executable it was built with.
    from agi_maestro.backends import vibe as vibe_module

    monkeypatch.setattr(vibe_module.shutil, "which", lambda name: None)

    assert VibeBackend(executable="/opt/bin/vibe").advisor_executable() == Path("/opt/bin/vibe")


def test_vibe_resolves_its_executable_from_path_when_none_is_injected(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.backends import vibe as vibe_module

    monkeypatch.setattr(vibe_module.shutil, "which", lambda name: "/opt/bin/vibe" if name == "vibe" else None)

    assert VibeBackend().advisor_executable() == Path("/opt/bin/vibe")


def test_agy_resolves_its_executable_through_its_own_discovery(tmp_path: Path) -> None:
    # agy lives in LOCALAPPDATA, not necessarily on PATH: its own discovery decides.
    from agi_maestro.agy_adapter import AntigravityCliAdapter

    exe = tmp_path / "agy.exe"
    exe.write_text("", encoding="utf-8")
    backend = AgyBackend(adapter=AntigravityCliAdapter(executable_override=str(exe)))

    assert backend.advisor_executable() == exe.resolve()


def test_compose_initial_prompt_puts_the_instructions_first() -> None:
    assert compose_initial_prompt(INSTRUCTIONS, QUESTION) == f"{INSTRUCTIONS}\n\n{QUESTION}"
    assert compose_initial_prompt(INSTRUCTIONS, "") == INSTRUCTIONS
    assert compose_initial_prompt("", QUESTION) == QUESTION
    assert compose_initial_prompt("  ", "  ") == ""
