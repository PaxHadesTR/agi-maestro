from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


from agi_maestro.db import connect, initialize
from agi_maestro.mcp_server import (
    AuditorMCPDispatcher,
    MCPStdioServer,
    register_mcp_server_config,
)
from agi_maestro.review import assert_not_markdown_checkbox, generate_review_report


def _setup_mcp_env(tmp_path: Path) -> tuple[Path, AuditorMCPDispatcher, MCPStdioServer]:
    db_path = tmp_path / "database" / "auditor.db"
    repo_path = tmp_path / "repo"
    (repo_path / "src").mkdir(parents=True, exist_ok=True)
    ledger_lines = [f"# line {i}" for i in range(1, 42)] + [
        "async def transfer_funds(account_id, amount):",
        "    # Unlocked read-modify-write across await boundary",
    ] + [f"    # body line {i}" for i in range(44, 58)] + ["    return account_id"]
    (repo_path / "src" / "ledger.py").write_text("\n".join(ledger_lines) + "\n", encoding="utf-8")

    client_lines = [f"# line {i}" for i in range(1, 10)] + [
        "def fetch(url):",
        "    # Timeout is 30s",
        "    return url",
    ]
    (repo_path / "src" / "client.py").write_text("\n".join(client_lines) + "\n", encoding="utf-8")

    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha Repo', ?, 'proj-alpha-1')""",
            (str(repo_path),),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES('RUN-MCP-1', 'alpha', 'DISPATCHED', '1111aaaa', '2222bbbb')"""
        )
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    server = MCPStdioServer(dispatcher)
    return db_path, dispatcher, server


def test_mcp_strict_schema_rejects_extra_fields_and_arbitrary_sql(tmp_path: Path) -> None:
    _, dispatcher, _ = _setup_mcp_env(tmp_path)

    # Extra property must be rejected
    with pytest.raises(ValueError, match="unexpected additional properties"):
        dispatcher.call_tool(
            "agimaestro_get_context",
            {"project_key": "alpha", "unknown_field": "nope"},
        )

    # Arbitrary SQL field must be rejected
    with pytest.raises(ValueError, match="arbitrary SQL fields are strictly forbidden"):
        dispatcher.call_tool(
            "agimaestro_get_context",
            {"project_key": "alpha", "sql": "DROP TABLE projects;"},
        )

    # Unsafe identifier with SQL injection syntax must be rejected
    with pytest.raises(ValueError, match="unsafe identifier format"):
        dispatcher.call_tool(
            "agimaestro_get_context",
            {"project_key": "alpha'; DROP TABLE projects;--"},
        )


def test_every_number_a_tool_declares_is_really_validated() -> None:
    """A `"type": "number"` field is checked like every other type (ADR 0016 §1).

    `validate_strict_schema` had branches for object, array, string, integer and boolean only, so a handler that
    answered `"0.25"` for `cost_usd`, or `true` for `percent_left`, passed the schema silently. Every number the tools
    declare is driven here, so a field the validator forgets is a failing test and not a wrong answer to a client.
    """
    from agi_maestro.mcp_server import TOOL_DEFINITIONS, validate_strict_schema

    checked: list[str] = []

    def walk(schema: Any, path: str) -> None:
        if isinstance(schema, dict):
            if schema.get("type") == "number":
                checked.append(path)
                # An int and a float are numbers; a bool, a string, a list and a dict are not (bool is an int).
                validate_strict_schema(0, schema, path)
                validate_strict_schema(0.5, schema, path)
                for wrong in ("0.5", True, False, None, [], {}):
                    with pytest.raises(ValueError, match="expected number"):
                        validate_strict_schema(wrong, schema, path)
                if "minimum" in schema:
                    with pytest.raises(ValueError, match="minimum"):
                        validate_strict_schema(schema["minimum"] - 1, schema, path)
                if "maximum" in schema:
                    with pytest.raises(ValueError, match="maximum"):
                        validate_strict_schema(schema["maximum"] + 1, schema, path)
            for key, value in schema.items():
                walk(value, f"{path}.{key}")
        elif isinstance(schema, list):
            for item in schema:
                walk(item, path)

    for tool in TOOL_DEFINITIONS:
        walk(tool.get("outputSchema") or {}, tool["name"])

    assert checked, "no tool declares a number any more: this test would then prove nothing"
    joined = " ".join(checked)
    assert "cost_usd" in joined and "uptime_seconds" in joined


def test_the_advisor_turns_tool_carries_the_conversation_and_the_screen(tmp_path: Path) -> None:
    """ADR 0018 §4: the tool's own description promises both, so a panel turn answers both.

    It answered neither — only `turn_id`, `answer`, `backend`, `model`, `status`, `created_at`, `question`, `error` and
    `cost_usd` — and `"turns": {"type": "array"}` meant no schema could catch it.
    """
    from agi_maestro import advisor
    from agi_maestro.db import connect

    db_path, dispatcher, _ = _setup_mcp_env(tmp_path)
    conversation = advisor.create_conversation(db_path)
    screen = {"route": "/ui/runs/RUN-1", "run_id": "RUN-1"}
    advisor.record_turn(
        db_path,
        advisor.AdvisorTurn(
            turn_id="TURN-PANEL",
            created_at="2026-12-15T10:00:00+00:00",
            backend="claude",
            model="opus",
            question="what is broken?",
            answer="two findings",
            session_id=conversation.session_id,
            screen=screen,
        ),
    )
    # An `ask` turn belongs to no conversation and carries no screen, and the answer says so with nulls.
    advisor.record_turn(
        db_path,
        advisor.AdvisorTurn(
            turn_id="TURN-ASK",
            created_at="2026-12-15T09:00:00+00:00",
            backend="claude",
            model="opus",
            question="what is broken?",
            answer="one finding",
        ),
    )

    turns = {turn["turn_id"]: turn for turn in dispatcher.call_tool("agimaestro_advisor_turns", {"limit": 5})["turns"]}

    assert turns["TURN-PANEL"]["session_id"] == conversation.session_id
    assert turns["TURN-PANEL"]["screen"] == screen
    assert turns["TURN-ASK"]["session_id"] is None
    assert turns["TURN-ASK"]["screen"] is None


def test_mcp_jsonrpc_end_to_end_and_review_report(tmp_path: Path) -> None:
    db_path, _, server = _setup_mcp_env(tmp_path)

    init_resp = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "agi-maestro"

    tools_resp = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {
        "agimaestro_get_context",
        "agimaestro_publish_report",
        "agimaestro_get_verification_context",
        "agimaestro_submit_verification",
        "agimaestro_get_verification_status",
        "agimaestro_finalize_verified_report",
        "agimaestro_list_findings",
        "agimaestro_save_decisions",
        "agimaestro_start_execution",
        "agimaestro_update_finding_execution",
        "agimaestro_finalize_execution",
        "agimaestro_get_status",
    }.issubset(tool_names)
    assert "agimaestro_authorize_execution" not in tool_names  # human-only: never offered over MCP

    # Publish primary candidate report via MCP tool call -> returns VERIFICATION_PENDING
    pub_resp = server.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "agimaestro_publish_report",
            "arguments": {
                "project_key": "alpha",
                "run_id": "RUN-MCP-1",
                "findings": [
                    {
                        "finding_id": "F-MCP-1",
                        "fingerprint": "fp-mcp-critical-race",
                        "title": "Async race condition in balance transfer",
                        "check_id": "BUG-CONCURRENCY",
                        "subcategory": "V1",
                        "severity": "CRITICAL",
                        "confidence": "CONFIRMED",
                        "file_path": "src/ledger.py",
                        "symbol": "transfer_funds",
                        "line_start": 42,
                        "line_end": 58,
                        "evidence": "Unlocked read-modify-write across await boundary",
                        "impact": "Double-spend under concurrent requests",
                        "recommendation": "Use atomic row-level update with WHERE balance >= amount",
                    },
                    {
                        "finding_id": "F-MCP-2",
                        "fingerprint": "fp-mcp-low-speculative",
                        "title": "Potential timeout tune",
                        "check_id": "BUG-ERRORS",
                        "subcategory": "V5",
                        "severity": "LOW",
                        "confidence": "SPECULATIVE",
                        "file_path": "src/client.py",
                        "symbol": "fetch",
                        "line_start": 10,
                        "line_end": 12,
                        "evidence": "Timeout is 30s",
                        "impact": "Slow fallback",
                        "recommendation": "Consider 10s timeout",
                    },
                ],
            },
        },
    })
    assert pub_resp is not None
    assert pub_resp["result"]["isError"] is False
    pub_data = pub_resp["result"]["structuredContent"]
    assert pub_data["status"] == "VERIFICATION_PENDING"
    vrun_id = pub_data["verification_run_id"]
    report_path = Path(pub_data["review_report_path"])
    assert report_path.is_file()

    # Submit second-pass verification verdicts and finalize canonical report via MCP
    sub_resp = server.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "agimaestro_submit_verification",
            "arguments": {
                "audit_run_id": "RUN-MCP-1",
                "verification_run_id": vrun_id,
                "verifier_metadata": {"invocation_mechanism": "mcp_direct", "actual_subagent_invocations": 0},
                "verifier_conversation_id": "conv-verifier-mcp-001",
                "verification_results": [
                    {
                        "candidate_finding_id": "F-MCP-1",
                        "verdict": "CONFIRMED",
                        "verified_severity": "CRITICAL",
                        "verified_confidence": "CONFIRMED",
                        "technical_rationale": "Verified unlocked read-modify-write across await boundary.",
                        "source_evidence": {
                            "file_path": "src/ledger.py",
                            "line_start": 42,
                            "line_end": 58,
                            "symbol": "transfer_funds",
                            "evidence_excerpt": "Unlocked read-modify-write across await boundary",
                        },
                        "remediation_review": "Atomic WHERE balance >= amount update is safe.",
                        "remediation_safe": True,
                        "acceptance_criteria": "Concurrent balance transfer test passes.",
                    },
                    {
                        "candidate_finding_id": "F-MCP-2",
                        "verdict": "CONFIRMED",
                        "verified_severity": "LOW",
                        "verified_confidence": "SPECULATIVE",
                        "technical_rationale": "Confirmed 30s timeout setting in fetch.",
                        "source_evidence": {
                            "file_path": "src/client.py",
                            "line_start": 10,
                            "line_end": 12,
                            "symbol": "fetch",
                            "evidence_excerpt": "Timeout is 30s",
                        },
                        "remediation_review": "Timeout adjustment is safe.",
                        "remediation_safe": True,
                        "acceptance_criteria": "Client timeout test passes.",
                    },
                ],
            },
        },
    })
    assert sub_resp is not None
    assert sub_resp["result"]["isError"] is False

    fin_resp = server.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "tools/call",
        "params": {
            "name": "agimaestro_finalize_verified_report",
            "arguments": {
                "audit_run_id": "RUN-MCP-1",
                "verification_run_id": vrun_id,
            },
        },
    })
    assert fin_resp is not None
    assert fin_resp["result"]["isError"] is False
    assert fin_resp["result"]["structuredContent"]["status"] == "READY_FOR_REVIEW"

    report_text = generate_review_report(db_path, project_key="alpha", run_id="RUN-MCP-1")
    assert "Severity vs. Confidence Matrix" in report_text
    assert "`src/ledger.py:L42-L58` (`transfer_funds`)" in report_text or "src/ledger.py:L42-L58 (`transfer_funds`)" in report_text
    assert "No Checkbox Authorization" in report_text

    # Save decisions via MCP
    save_resp = server.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "agimaestro_save_decisions",
            "arguments": {
                "project_key": "alpha",
                "run_id": "RUN-MCP-1",
                "decisions": [
                    {"finding_id": "F-MCP-1", "decision": "APPLY", "note": "Approve race fix"},
                    {"finding_id": "F-MCP-2", "decision": "DISMISS", "note": "Acceptable timeout"},
                ],
            },
        },
    })
    assert save_resp is not None
    assert save_resp["result"]["isError"] is False
    assert save_resp["result"]["structuredContent"]["execution_authorized"] is False

    # Authorization is human-only: the MCP tool refuses (use `cli.py authorize-execution` in a terminal)
    auth_resp = server.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "agimaestro_authorize_execution",
            "arguments": {
                "project_key": "alpha",
                "run_id": "RUN-MCP-1",
                "confirmation": "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
            },
        },
    })
    assert auth_resp is not None
    assert auth_resp["result"]["isError"] is True
    assert "human-only" in json.dumps(auth_resp["result"])


def test_register_mcp_server_preserves_existing_and_handles_empty_file(tmp_path: Path) -> None:
    mcp_cfg = tmp_path / "mcp_config.json"
    # 0-byte empty file case (matching real ~/.gemini/config/mcp_config.json initial state)
    mcp_cfg.write_text("", encoding="utf-8")

    res1 = register_mcp_server_config(mcp_cfg, app_home=tmp_path, python_exe="python")
    assert res1["server_name"] == "agi-maestro"
    from agi_maestro import paths

    entry = res1["entry"]
    assert entry["args"] == ["-P", "-m", "agi_maestro", "mcp-serve"]  # no source file path (ADR 0002)
    assert entry["env"]["AGI_MAESTRO_HOME"] == str(tmp_path.resolve())
    assert str(paths.import_root()) in entry["env"]["PYTHONPATH"]  # a source checkout works too

    # Add another MCP server and re-run registration -> must preserve existing server
    loaded = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    loaded["mcpServers"]["existing-custom-server"] = {"url": "https://example.com/mcp"}
    mcp_cfg.write_text(json.dumps(loaded), encoding="utf-8")

    res2 = register_mcp_server_config(mcp_cfg, app_home=tmp_path, python_exe="python")
    assert "existing-custom-server" in res2["preserved_servers"]
    final_data = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert "existing-custom-server" in final_data["mcpServers"]
    assert "agi-maestro" in final_data["mcpServers"]

    with pytest.raises(RuntimeError, match="Markdown checkboxes"):
        assert_not_markdown_checkbox("- [x] Approve F-MCP-1")


def test_register_mcp_preserves_antigravity_auditor_entry(tmp_path: Path) -> None:
    mcp_cfg = tmp_path / "mcp_config.json"
    existing_entry = {"command": "python", "args": ["-m", "antigravity_auditor", "mcp-serve"]}
    mcp_cfg.write_text(
        json.dumps({"mcpServers": {"antigravity-auditor": existing_entry}}),
        encoding="utf-8",
    )

    res = register_mcp_server_config(mcp_cfg, app_home=tmp_path, python_exe="python")
    assert res["server_name"] == "agi-maestro"
    assert "antigravity-auditor" in res["preserved_servers"]

    final_data = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert final_data["mcpServers"]["antigravity-auditor"] == existing_entry
    assert "agi-maestro" in final_data["mcpServers"]
    assert final_data["mcpServers"]["agi-maestro"]["args"] == ["-P", "-m", "agi_maestro", "mcp-serve"]
