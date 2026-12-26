"""The program's MCP tool names and the program-owned client instructions.

ADR 0013 §4: the tools carry the program's own names (`agimaestro_*`); the v1 names are gone, so a call to one is
answered as an unknown tool; the server returns the client instructions as the MCP `instructions` field and as the
one prompt `agimaestro_workflow`; the v1 skills and their installer are gone.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli
from agi_maestro.db import connect, initialize
from agi_maestro.mcp_server import (
    EXECUTION_TOOL_NAMES,
    HUMAN_ONLY_TOOL_NAMES,
    TOOL_DEFINITIONS,
    AuditorMCPDispatcher,
    MCPStdioServer,
)
from agi_maestro.prompts import (
    CLIENT_INSTRUCTIONS,
    PRIMARY_PROTOCOL,
    VERIFIER_PROTOCOL,
    WORKFLOW_PROMPT_NAME,
    load_client_instructions,
    load_protocol,
)


def _dispatcher(tmp_path: Path, **kwargs: Any) -> AuditorMCPDispatcher:
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    return AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path, **kwargs)


# --- tool names ---------------------------------------------------------------------------------------------------


def test_every_tool_is_listed_under_its_new_name_only(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path)
    listed = {t["name"] for t in dispatcher.list_tools()}

    assert listed
    assert all(name.startswith("agimaestro_") for name in listed)
    assert not any(name.startswith("auditor_") for name in listed)
    # The human-only step is never offered, and the execution tools are offered by default in library use.
    assert not listed & HUMAN_ONLY_TOOL_NAMES
    assert EXECUTION_TOOL_NAMES <= listed
    # Every definition carries the program name. A tool added after the rename (the advisor's management tools,
    # ADR 0013 §3) has no v1 name, and the v1 names are gone entirely.
    assert all(t["name"].startswith("agimaestro_") for t in TOOL_DEFINITIONS)


def test_a_v1_tool_name_is_an_unknown_tool(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path)

    # The v1 name is gone: it is answered exactly like any other name that is not a tool.
    with pytest.raises(ValueError) as old_exc:
        dispatcher.call_tool("auditor_get_status", {})
    with pytest.raises(ValueError) as unknown_exc:
        dispatcher.call_tool("not_a_tool", {})
    assert str(old_exc.value) == "Unknown MCP tool: auditor_get_status"
    assert str(unknown_exc.value) == "Unknown MCP tool: not_a_tool"

    # The same answer over JSON-RPC, and no v1 name in the tool list.
    server = MCPStdioServer(dispatcher)
    answer = server.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "auditor_get_status", "arguments": {}},
        }
    )
    assert answer["result"]["isError"] is True
    assert answer["result"]["structuredContent"] == {
        "error": "Unknown MCP tool: auditor_get_status",
        "error_type": "ValueError",
    }
    assert not any(t["name"].startswith("auditor_") for t in dispatcher.list_tools())


def test_the_human_only_name_is_refused(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path)
    args = {
        "project_key": "svc1",
        "run_id": "R-1",
        "confirmation": "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    }

    with pytest.raises(PermissionError, match="human-only"):
        dispatcher.call_tool("agimaestro_authorize_execution", args)


def test_the_sarif_export_tool_is_listed_and_read_only(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path)
    listed = {t["name"] for t in dispatcher.list_tools()}

    # ADR 0016 §1: a read tool, offered to every registered client, and never one of the human-only steps.
    assert "agimaestro_export_report" in listed
    assert "agimaestro_export_report" not in HUMAN_ONLY_TOOL_NAMES
    assert "agimaestro_export_report" not in EXECUTION_TOOL_NAMES


def test_the_sarif_export_tool_returns_the_document(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path)
    with connect(dispatcher.db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'p')",
            (str(tmp_path),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('R-1', 'p', 'READY_FOR_REVIEW')"
        )
        conn.commit()

    document = dispatcher.call_tool("agimaestro_export_report", {"run_id": "R-1"})

    assert document["version"] == "2.1.0"
    assert document["runs"][0]["properties"]["run_id"] == "R-1"
    assert document["runs"][0]["results"] == []
    with pytest.raises(RuntimeError, match="Unknown audit run"):
        dispatcher.call_tool("agimaestro_export_report", {"run_id": "R-NOPE"})


def test_an_execution_tool_is_refused_when_execution_tools_are_off(tmp_path: Path) -> None:
    dispatcher = _dispatcher(tmp_path, allow_execution_tools=False)

    for new_name in sorted(EXECUTION_TOOL_NAMES):
        with pytest.raises(PermissionError, match="disabled"):
            dispatcher.call_tool(new_name, {"project_key": "svc1"})


# --- client instructions ------------------------------------------------------------------------------------------


def test_initialize_returns_the_program_instructions_and_offers_prompts(tmp_path: Path) -> None:
    server = MCPStdioServer(_dispatcher(tmp_path))

    init = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})

    result = init["result"]
    assert result["capabilities"]["prompts"] is not None
    assert result["capabilities"]["tools"] is not None
    instructions = result["instructions"]
    assert instructions == load_client_instructions()
    # The instructions carry the rules the client agent must follow.
    assert "agimaestro_audit_now" in instructions
    assert "agimaestro_get_status" in instructions
    assert "agimaestro_list_findings" in instructions
    assert "agimaestro_export_report" in instructions
    assert "agimaestro_save_decisions" in instructions
    assert "agimaestro approve --project <key>" in instructions
    assert "15-30 minutes" in instructions
    assert "untrusted" in instructions


def test_prompts_list_and_get_return_the_workflow_prompt(tmp_path: Path) -> None:
    server = MCPStdioServer(_dispatcher(tmp_path))

    listed = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"})
    prompts = listed["result"]["prompts"]
    assert [p["name"] for p in prompts] == [WORKFLOW_PROMPT_NAME]
    assert prompts[0]["description"]

    got = server.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": WORKFLOW_PROMPT_NAME}}
    )
    messages = got["result"]["messages"]
    assert len(messages) == 1
    assert messages[0]["role"] == "user"
    assert messages[0]["content"]["type"] == "text"
    assert messages[0]["content"]["text"] == load_client_instructions()


def test_an_unknown_prompt_is_an_error(tmp_path: Path) -> None:
    server = MCPStdioServer(_dispatcher(tmp_path))

    got = server.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "nope"}}
    )

    assert "result" not in got
    assert "Unknown MCP prompt" in got["error"]["message"]


def test_a_missing_instructions_file_fails_closed(tmp_path: Path) -> None:
    # A package root without prompts/client/instructions.md: initialize must not answer with empty instructions.
    server = MCPStdioServer(_dispatcher(tmp_path), package_root=tmp_path / "empty_package")

    init = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert "result" not in init
    assert init["error"]["code"] == -32603
    assert CLIENT_INSTRUCTIONS in init["error"]["message"]

    got = server.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": WORKFLOW_PROMPT_NAME}}
    )
    assert "result" not in got
    assert got["error"]["code"] == -32603


# --- the protocols the program injects ----------------------------------------------------------------------------


def _protocol_block(prompt: str, protocol_name: str) -> str:
    begin = f"=== BEGIN TRUSTED AUDIT PROTOCOL INSTRUCTIONS ({protocol_name}) ==="
    end = f"=== END TRUSTED AUDIT PROTOCOL INSTRUCTIONS ({protocol_name}) ==="
    assert begin in prompt and end in prompt
    return prompt[prompt.index(begin) : prompt.index(end)]


def test_the_primary_and_verification_prompts_carry_the_new_protocols(tmp_path: Path) -> None:
    from agi_maestro.cli import build_primary_audit_prompt
    from agi_maestro.verification import _format_verification_prompt

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("def val():\n    return 1\n", encoding="utf-8")

    primary = build_primary_audit_prompt(
        project={"project_key": "p", "display_name": "P"},
        repo=repo,
        run_id="R-1",
        commit="0" * 40,
        tree_hash="H",
        repo_metadata={
            "head_commit": "0" * 40,
            "branch": "main",
            "is_clean": True,
            "staged_summary": "(none)",
            "unstaged_summary": "(none)",
            "untracked_summary": "(none)",
            "manifest": {"entries": [], "is_truncated": False, "coverage_status": "COMPLETE",
                         "total_discovered": 0, "included_count": 0,
                         "excluded_sensitive_count": 0, "unsupported_binary_count": 0},
        },
    )
    verification = _format_verification_prompt(
        project_key="p",
        display_name="P",
        repo_path=str(repo),
        audit_run_id="R-1",
        vrun_id="V-1",
        snapshot_id="S-1",
        base_commit_sha="0" * 40,
        claims_block=[],
    )

    primary_block = _protocol_block(primary, PRIMARY_PROTOCOL)
    verifier_block = _protocol_block(verification, VERIFIER_PROTOCOL)

    # The new protocol text is there, with every substantive rule.
    for text in (primary_block, verifier_block):
        assert "Antigravity" not in text
        assert "SKILL.md" not in text
        assert "project-auditor-orchestrator" not in text
        assert "independent-audit-verifier" not in text
        assert "agimaestro_" not in text
        assert "auditor_" not in text
        assert "MCP" not in text
        assert "the Auditor" not in text

    assert "## The checks and the passes" in primary_block
    assert "## Read-only analysis" in primary_block
    assert "## Evidence requirements" in primary_block
    assert "## Verdicts the verifier assigns" in primary_block
    assert "## Duplicates" in primary_block
    assert "## Severity recalibration" in primary_block
    assert "`CONFIRMED`" in primary_block
    assert "`PARTIALLY_CONFIRMED`" in primary_block
    assert "`REJECTED`" in primary_block
    assert "`UNVERIFIABLE`" in primary_block

    assert "## Independence" in verifier_block
    assert "Never rely on the primary's reasoning" in verifier_block
    assert "`CONFIRMED`" in verifier_block
    assert "`PARTIALLY_CONFIRMED`" in verifier_block
    assert "`REJECTED`" in verifier_block
    assert "`UNVERIFIABLE`" in verifier_block
    assert "## Duplicates" in verifier_block
    assert "recalibrate" in verifier_block.lower()

    # Neither prompt names a skill or an Antigravity conversation any more.
    for prompt in (primary, verification):
        assert "Antigravity" not in prompt
        assert "SKILL.md" not in prompt
        assert "project-auditor-orchestrator" not in prompt
        assert "independent-audit-verifier" not in prompt


def test_the_protocol_hash_is_written_to_skill_version_hash(tmp_path: Path) -> None:
    from agi_maestro.prompts import protocol_hash
    from agi_maestro.verification import _persist_quality_metrics

    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) VALUES('p', 'P', ?, 'p')",
            (str(tmp_path),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('R-1', 'p', 'VERIFICATION_PENDING', 'abc', 'h')",
        )
        conn.execute(
            """INSERT INTO audit_verification_runs (verification_run_id, audit_run_id, project_key, status, snapshot_id,
                   base_commit_sha, idempotency_key)
               VALUES ('V-1', 'R-1', 'p', 'DISPATCHING', 'snap-1', 'abc', 'idem-v-1')""",
        )
        conn.commit()
        _persist_quality_metrics(
            conn,
            project_key="p",
            audit_run_id="R-1",
            verification_run_id="V-1",
            verifier_model_id=None,
            total_primary_candidates=0,
            verifier_discovered_candidates=0,
            confirmed_findings=0,
            partially_confirmed_findings=0,
            rejected_findings=0,
            unverifiable_findings=0,
            evidence_validation_failures=0,
            fabricated_reference_detections=0,
            severity_changes=0,
            confidence_changes=0,
            remediation_proposals_rejected=0,
            dispatch_failures=0,
            verification_duration_seconds=None,
            actual_subagent_invocations=0,
        )
        conn.commit()
        row = conn.execute(
            "SELECT skill_version_hash FROM audit_quality_metrics WHERE audit_run_id='R-1'"
        ).fetchone()

    assert row["skill_version_hash"] == protocol_hash(VERIFIER_PROTOCOL)[:16]


# --- the removed v1 machinery -------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["inventory-skills", "install-global-skills"])
def test_the_removed_commands_are_gone(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["cli.py", command])
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "database" / "auditor.db")
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 2  # a usage error
    assert f"unknown command '{command}'" in capsys.readouterr().err


def test_the_skill_module_and_its_functions_are_gone() -> None:
    import importlib

    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("agi_maestro.skills")

    from agi_maestro import prompts

    for removed in (
        "inventory",
        "inventory_rules",
        "discover_skill_files",
        "relevant_skill_instruction",
        "sanitize_skill_inventory_for_model",
        "install_global_skills_safely",
        "compute_skill_dir_hash",
        "load_trusted_skill_content",
        "format_trusted_skill_section",
        "resolve_trusted_skill_path",
    ):
        assert not hasattr(prompts, removed), removed
    assert not hasattr(cli, "sync_inventory")


def test_the_v1_skill_directories_are_gone() -> None:
    package_root = Path(__file__).resolve().parents[1] / "src" / "agi_maestro"
    assert not (package_root / "prompts" / "project-auditor-orchestrator").exists()
    assert not (package_root / "prompts" / "independent-audit-verifier").exists()
    assert (package_root / "prompts" / "audit" / "primary-protocol.md").is_file()
    assert (package_root / "prompts" / "audit" / "verifier-protocol.md").is_file()
    assert (package_root / "prompts" / "client" / "instructions.md").is_file()


def test_the_skill_inventory_table_stays_but_nothing_writes_to_it(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) VALUES('p', 'P', ?, 'p')", (str(tmp_path),)
        )
        conn.commit()

    dispatcher.call_tool("agimaestro_get_context", {"project_key": "p"})

    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM skill_inventory").fetchone()[0] == 0


def test_the_protocols_are_loadable_package_data() -> None:
    assert load_protocol(PRIMARY_PROTOCOL).strip()
    assert load_protocol(VERIFIER_PROTOCOL).strip()
    assert load_client_instructions().strip()
