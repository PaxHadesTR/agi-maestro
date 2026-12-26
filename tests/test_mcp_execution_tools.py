"""MCP execution tools: terminal approval, auto-approve, refusal reasons, APPLY gating and human-only
authorization.

Regression: the presence check used to accept only `approval_token`, but the terminal approval
(`cli.py authorize-execution`) hands out only an `approval_id` and the policy path sends
`auto_approve=true` + `run_id`; both must reach the handler.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.db import authorize_execution, connect  # noqa: E402
from agi_maestro.mcp_server import EXECUTION_TOOL_NAMES, AuditorMCPDispatcher, MCPStdioServer  # noqa: E402
from test_apply_policy_and_quota import _set_policy, ready  # noqa: E402,F401


def test_terminal_approval_id_starts_execution(ready: dict[str, Any]) -> None:
    auth = authorize_execution(ready["db"], project_key="svc1", run_id="R-AP",
                               confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION")
    out = ready["d"].call_tool("agimaestro_start_execution",
                               {"project_key": "svc1", "approval_id": auth["approval_id"]})
    assert out["approval"] == {"mode": "human_terminal"}
    assert Path(out["worktree_path"]).is_dir()
    assert out["approved_finding_ids"] == ["F-AP-1"]


def test_auto_approve_with_run_id_starts_execution(ready: dict[str, Any]) -> None:
    _set_policy(ready["db"])
    out = ready["d"].call_tool("agimaestro_start_execution",
                               {"project_key": "svc1", "run_id": "R-AP", "auto_approve": True})
    assert out["approval"]["mode"] == "auto_policy"


def test_full_terminal_approved_fix_runs_end_to_end(ready: dict[str, Any]) -> None:
    """start -> begin -> verify -> finalize, ending in a local review branch."""
    d = ready["d"]
    auth = authorize_execution(ready["db"], project_key="svc1", run_id="R-AP",
                               confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION")

    def call(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        return d.call_tool(tool, args)

    started = call("agimaestro_start_execution", {"project_key": "svc1", "approval_id": auth["approval_id"]})
    exec_id, wt = started["exec_id"], Path(started["worktree_path"])
    call("agimaestro_update_finding_execution",
         {"project_key": "svc1", "exec_id": exec_id, "finding_id": "F-AP-1", "action": "begin"})
    (wt / "mod.py").write_text("def val() -> int:\n    return 1\n", encoding="utf-8")
    call("agimaestro_update_finding_execution", {
        "project_key": "svc1", "exec_id": exec_id, "finding_id": "F-AP-1", "action": "verify",
        "happy_test_passed": True, "adversarial_test_passed": True, "red_team_passed": True})
    fin = call("agimaestro_finalize_execution", {"project_key": "svc1", "exec_id": exec_id, "integration_test_passed": True})
    review = fin["review"]
    assert review["approval"] == "human_terminal"
    assert review["branch"].startswith("audit-fix/") and review["merged"] is False and review["pushed"] is False
    assert "mod.py" in review["files_changed"]
    assert "-> int" not in (ready["repo"] / "mod.py").read_text(encoding="utf-8")  # user's working tree untouched


def test_the_mcp_finalize_discards_the_checkpoints_of_the_data_directory(
    ready: dict[str, Any], tmp_path: Path
) -> None:
    """The database may sit outside the data directory, so its parent's parent is not the home (ADR 0004)."""
    home = tmp_path / "elsewhere-home"
    home.mkdir()
    d = AuditorMCPDispatcher(db_path=ready["db"], app_home=home)
    auth = authorize_execution(
        ready["db"], project_key="svc1", run_id="R-AP",
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    )
    started = d.call_tool("agimaestro_start_execution", {"project_key": "svc1", "approval_id": auth["approval_id"]})
    exec_id, worktree = started["exec_id"], Path(started["worktree_path"])
    d.call_tool(
        "agimaestro_update_finding_execution",
        {"project_key": "svc1", "exec_id": exec_id, "finding_id": "F-AP-1", "action": "begin"},
    )
    (worktree / "mod.py").write_text("def val() -> int:\n    return 1\n", encoding="utf-8")
    d.call_tool("agimaestro_update_finding_execution", {
        "project_key": "svc1", "exec_id": exec_id, "finding_id": "F-AP-1", "action": "verify",
        "happy_test_passed": True, "adversarial_test_passed": True, "red_team_passed": True})
    checkpoints = home / "checkpoints" / exec_id
    assert checkpoints.is_dir()  # the step's own snapshot, under the data directory

    d.call_tool(
        "agimaestro_finalize_execution",
        {"project_key": "svc1", "exec_id": exec_id, "integration_test_passed": True},
    )

    assert not checkpoints.exists()


def test_auto_approve_refusal_reasons_reach_the_caller(ready: dict[str, Any]) -> None:
    with pytest.raises(PermissionError) as exc:  # no policy -> disabled
        ready["d"].call_tool("agimaestro_start_execution",
                            {"project_key": "svc1", "run_id": "R-AP", "auto_approve": True})
    text = str(exc.value)
    assert "MISSING_APPROVAL" not in text
    assert "disabled" in text


@pytest.mark.parametrize("args, expected", [
    ({"project_key": "svc1"}, "chat_approved=true"),  # simple mode: tells the agent to ask in the chat
    ({"project_key": "svc1", "run_id": "R-AP", "auto_approve": False}, "chat_approved=true"),
    ({"project_key": "svc1", "auto_approve": True}, "disabled"),  # latest run, but no policy
])
def test_start_execution_without_an_approval_is_refused_with_the_way_forward(
    ready: dict[str, Any], args: dict, expected: str
) -> None:
    with pytest.raises(PermissionError) as exc:
        ready["d"].call_tool("agimaestro_start_execution", args)
    assert expected in str(exc.value)
    with connect(ready["db"]) as conn:
        assert conn.execute("SELECT COUNT(*) FROM execution_runs").fetchone()[0] == 0


def test_unknown_approval_id_is_refused_by_the_handler(ready: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="not found"):
        ready["d"].call_tool("agimaestro_start_execution",
                             {"project_key": "svc1", "approval_id": "APPR-doesnotexist"})


def _mcp_call(dispatcher: AuditorMCPDispatcher, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """A tools/call the way an MCP client sends it."""
    res = MCPStdioServer(dispatcher).handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    return res["result"]


def test_unknown_approval_id_is_refused_over_mcp(ready: dict[str, Any]) -> None:
    res = _mcp_call(ready["d"], "agimaestro_start_execution", {"project_key": "svc1", "approval_id": "APPR-doesnotexist"})
    assert res["isError"] is True and "not found" in json.dumps(res)
    assert res["structuredContent"]["error_type"] == "RuntimeError"  # errors are structured as well


@pytest.mark.parametrize("value, enabled", [(None, True), ("0", False), ("off", False), ("1", True), ("yes", True)])
def test_apply_over_mcp_is_on_unless_switched_off(monkeypatch: pytest.MonkeyPatch, value: str | None,
                                              enabled: bool) -> None:
    from agi_maestro.mcp_server import apply_enabled

    if value is None:
        monkeypatch.delenv("AGI_MAESTRO_APPLY", raising=False)
    else:
        monkeypatch.setenv("AGI_MAESTRO_APPLY", value)
    assert apply_enabled() is enabled


def test_execution_tools_are_withheld_when_apply_is_disabled(ready: dict[str, Any]) -> None:
    d = AuditorMCPDispatcher(db_path=ready["db"], app_home=ready["db"].parent.parent, allow_execution_tools=False)
    names = {t["name"] for t in d.list_tools()}
    assert not names & EXECUTION_TOOL_NAMES and "agimaestro_get_status" in names
    auth = authorize_execution(ready["db"], project_key="svc1", run_id="R-AP",
                               confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION")
    res = _mcp_call(d, "agimaestro_start_execution", {"project_key": "svc1", "approval_id": auth["approval_id"]})
    assert res["isError"] is True and "disabled" in json.dumps(res)
    with connect(ready["db"]) as conn:  # the approval was not consumed
        assert conn.execute("SELECT status FROM execution_approvals WHERE approval_id=?",
                            (auth["approval_id"],)).fetchone()[0] == "AUTHORIZED"


def test_execution_authorization_is_never_possible_over_mcp(ready: dict[str, Any]) -> None:
    assert "agimaestro_authorize_execution" not in {t["name"] for t in ready["d"].list_tools()}
    res = _mcp_call(ready["d"], "agimaestro_authorize_execution",
                    {"project_key": "svc1", "run_id": "R-AP", "confirmation": "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION"})
    assert res["isError"] is True and "human-only" in json.dumps(res)
    with connect(ready["db"]) as conn:
        assert conn.execute("SELECT COUNT(*) FROM execution_approvals").fetchone()[0] == 0
