"""ADR 0013 §5: `--json` everywhere, the documented exit codes, and the commands the MCP server had first.

Every test here patches `cli.DB_PATH`, `cli.APP_HOME` and `sys.argv` and calls `cli.main()` (the pattern of
`tests/test_cli_agents.py`), or calls `cli.run()` with `cli.main` patched to raise. No test starts a real backend,
runs a real audit or touches a real installation.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, cli_text
from agi_maestro import db as db_module
from agi_maestro.cli_exit import NeedsHuman, NoBackend, Refused, StaleState
from agi_maestro.db import connect, initialize


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    # cli.main() pins the routing store for the process; keep this test's database out of that global.
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _project(db: Path, tmp_path: Path, key: str) -> None:
    """One enabled project, the way `register` writes it: a command that names a key needs it to exist."""
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES(?, ?, ?, 'ag-1')", (key, key, str(tmp_path / key)))
        conn.commit()


def _commands(parser: argparse.ArgumentParser,
              prefix: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], argparse.ArgumentParser]]:
    """Every leaf command of the parser, with the words that select it."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return [item for name, child in action.choices.items() for item in _commands(child, (*prefix, name))]
    return [(prefix, parser)]


def _options(parser: argparse.ArgumentParser) -> set[str]:
    return {option for action in parser._actions for option in action.option_strings}


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- `--json` on every command ------------------------------------------------------------------------------------


def test_every_command_accepts_json() -> None:
    commands = _commands(cli.build_parser())
    assert len(commands) > 50, "the walk must reach every command, not only the top level"
    missing = [path for path, leaf in commands if "--json" not in _options(leaf)]
    assert missing == []


@pytest.mark.parametrize("argv", [
    ["init"],
    ["status"],
    ["findings"],
    ["discover-projects"],
    ["integrity-check"],
    ["backup"],
    ["weekly"],
    ["model-status"],
    ["agents"],
    ["models", "overview"],
    ["models", "measurements"],
    ["models", "proposal", "show"],
    ["schedule", "status"],
    ["mcp", "list"],
    ["mcp-serve"],
])
def test_a_command_without_required_options_parses_json(argv: list[str]) -> None:
    args = cli.build_parser().parse_args([*argv, "--json"])
    assert args.json is True


def test_json_is_added_once_and_keeps_the_commands_that_had_it() -> None:
    parser = cli.build_parser()
    for path, leaf in _commands(parser):
        assert sum(1 for action in leaf._actions if "--json" in action.option_strings) == 1, path


# --- the exit codes -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("exc, code", [
    (cli_exit.CliExit("a plain error"), 1),
    (NeedsHuman("an approval is needed"), 3),
    (Refused("the policy refused it"), 4),
    (NoBackend("no eligible model"), 5),
    (StaleState("the snapshot moved"), 6),
    (RuntimeError("something else"), 1),
    (PermissionError("the auto-approval limit"), 4),
])
def test_run_maps_every_exception_to_its_exit_code(monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str],
                                                   exc: BaseException, code: int) -> None:
    def fail() -> None:
        raise exc

    monkeypatch.setattr(cli, "main", fail)
    monkeypatch.setattr(cli, "JSON_MODE", False)
    with pytest.raises(SystemExit) as raised:
        cli.run()
    assert raised.value.code == code
    assert "ERROR" in capsys.readouterr().err


@pytest.mark.parametrize("exc, code", [
    (NeedsHuman("an approval is needed"), 3),
    (Refused("the policy refused it"), 4),
    (NoBackend("no eligible model"), 5),
    (StaleState("the snapshot moved"), 6),
    (RuntimeError("something else"), 1),
])
def test_run_prints_the_json_error_document_under_json(monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str],
                                                       exc: BaseException, code: int) -> None:
    def fail() -> None:
        raise exc

    monkeypatch.setattr(cli, "main", fail)
    monkeypatch.setattr(cli, "JSON_MODE", True)
    monkeypatch.setattr(cli, "_DOCUMENT_PRINTED", False)
    with pytest.raises(SystemExit) as raised:
        cli.run()
    assert raised.value.code == code
    out, err = capsys.readouterr()
    assert json.loads(out) == {"error": str(exc), "exit_code": code}
    assert err == ""


def test_a_command_that_printed_its_document_keeps_stdout_to_one_document(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # `models sync --json` prints its result and then exits 6: the error line goes to stderr, not a second document.
    monkeypatch.setattr(cli, "JSON_MODE", True)
    monkeypatch.setattr(cli, "_DOCUMENT_PRINTED", False)
    cli._print_json({"table_health": {"status": "STALE"}})

    def fail() -> None:
        raise StaleState("The routing table is STALE.")

    monkeypatch.setattr(cli, "main", fail)
    with pytest.raises(SystemExit) as raised:
        cli.run()
    assert raised.value.code == 6
    out, err = capsys.readouterr()
    assert json.loads(out) == {"table_health": {"status": "STALE"}}
    assert "STALE" in err


def test_the_exception_classes_keep_the_old_callers_working() -> None:
    # A RuntimeError, so the pipeline's own handlers still record the failure ...
    assert issubclass(StaleState, RuntimeError) and issubclass(NoBackend, RuntimeError)
    # ... and a SystemExit, so a caller that runs main() directly sees the documented code.
    assert issubclass(NeedsHuman, SystemExit)
    assert (NeedsHuman("x").code, Refused("x").code, NoBackend("x").code, StaleState("x").code) == (3, 4, 5, 6)


def test_progress_goes_to_stderr_under_json(monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "JSON_MODE", True)
    cli._progress("working")
    out, err = capsys.readouterr()
    assert out == "" and "working" in err


# --- the re-mapped sites ------------------------------------------------------------------------------------------


def test_audit_now_that_does_not_finish_exits_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["audit-now", "--project", "svc", "--json"])
    _project(db, tmp_path, "svc")
    monkeypatch.setattr(cli, "scheduled_audit",
                        lambda *args, **kwargs: {"project_key": "svc", "result": "PRIMARY_FAILED"})
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 1
    assert json.loads(capsys.readouterr().out)["result"] == "PRIMARY_FAILED"


def test_audit_now_that_skips_for_review_is_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["audit-now", "--project", "svc", "--json"])
    _project(db, tmp_path, "svc")
    monkeypatch.setattr(cli, "scheduled_audit",
                        lambda *args, **kwargs: {"project_key": "svc", "result": "SKIPPED_AWAITING_REVIEW"})
    cli.main()  # no SystemExit
    assert json.loads(capsys.readouterr().out)["result"] == "SKIPPED_AWAITING_REVIEW"


def test_a_run_that_is_no_longer_reviewable_is_stale_state(tmp_path: Path) -> None:
    from agi_maestro.executor import start_isolated_execution

    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    repo = tmp_path / "repo"
    repo.mkdir()
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc', 'Svc', ?, 'ag-1')", (str(repo),))
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                     "VALUES('R-1', 'svc', 'ARCHIVED', 'abc', 'th')")
        conn.execute(
            "INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token, approved_finding_ids,"
            " base_commit, working_tree_hash, status, expires_at) "
            "VALUES('APPR-1', 'svc', 'R-1', 'agya_token_1', '[\"F-1\"]', 'abc', 'th', 'AUTHORIZED', ?)",
            (expires,),
        )
        conn.commit()

    with pytest.raises(StaleState) as raised:
        start_isolated_execution(db, project_key="svc", approval_token="agya_token_1",
                                 worktrees_root=tmp_path / "worktrees", min_free_mb=1)
    assert "is in status 'ARCHIVED'" in str(raised.value)
    assert isinstance(raised.value, RuntimeError)  # the existing callers and tests keep working


def test_a_routed_dispatch_with_no_candidate_exits_five(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["model-dispatch", "--task", "ROUTINE_VERIFICATION", "--prompt", "p", "--json"])
    monkeypatch.setattr(cli, "dispatch_routed_task", lambda **kwargs: {
        "ok": False, "status": "BLOCKED", "blocked": True, "blocked_reason": "no eligible model",
        "decision": {},
    })
    with pytest.raises(NoBackend) as raised:
        cli.main()
    assert raised.value.code == 5
    assert json.loads(capsys.readouterr().out)["blocked_reason"] == "no eligible model"


def test_a_human_only_command_without_a_terminal_exits_three(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["approve", "--project", "svc", "--run-id", "R-1"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(cli, "_apply_preview",
                        lambda project, run: [{"finding_id": "F-1", "severity": "HIGH", "model_independent": 1}])
    monkeypatch.setattr(cli, "authorize_execution",
                        lambda *args, **kwargs: pytest.fail("nothing may be authorized without a terminal"))
    with pytest.raises(NeedsHuman) as raised:
        cli.main()
    assert raised.value.code == 3


def test_a_human_only_command_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["approve", "--project", "svc", "--run-id", "R-1"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(cli, "_apply_preview",
                        lambda project, run: [{"finding_id": "F-1", "severity": "HIGH", "model_independent": 1}])
    monkeypatch.setattr(cli, "authorize_execution",
                        lambda *args, **kwargs: pytest.fail("the advisor must never authorize an execution"))
    with pytest.raises(NeedsHuman) as raised:
        cli.main()
    assert raised.value.code == 3


def test_models_sync_with_a_stale_table_is_stale_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["models", "sync", "--json"])
    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog",
                        lambda *args, **kwargs: {"backend": "agy", "status": "UNCHANGED"})
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health",
                        lambda *args, **kwargs: {"status": "STALE", "missing_models": ["gemini-4-neon-high"],
                                                 "tiers": []})
    with pytest.raises(StaleState) as raised:
        cli.main()
    assert raised.value.code == 6
    assert json.loads(capsys.readouterr().out)["table_health"]["status"] == "STALE"


def test_models_sync_with_an_error_is_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["models", "sync", "--json"])
    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog",
                        lambda *args, **kwargs: {"backend": "agy", "status": "ERROR", "error": "agy models failed"})
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health",
                        lambda *args, **kwargs: {"status": "HEALTHY", "tiers": []})
    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()
    assert raised.value.code == 1
    assert "agy models failed" in str(raised.value)


def test_a_policy_proposal_error_is_refused_and_another_is_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    from agi_maestro.model_routing_proposals import ProposalError

    _cli(tmp_path, monkeypatch, ["models", "proposal", "create", "--set", "STANDARD=agy:x", "--note", "n", "--json"])

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ProposalError("agy:x is not eligible", policy=True)

    monkeypatch.setattr("agi_maestro.model_routing_proposals.create_manual_proposal", refuse)
    with pytest.raises(Refused) as raised:
        cli.main()
    assert raised.value.code == 4

    def fail(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ProposalError("A manual proposal needs a note (the evidence for the change).")

    monkeypatch.setattr("agi_maestro.model_routing_proposals.create_manual_proposal", fail)
    with pytest.raises(cli_exit.CliExit) as raised_plain:
        cli.main()
    assert raised_plain.value.code == 1


# --- the commands the MCP server had first ------------------------------------------------------------------------


def test_findings_calls_the_list_findings_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["findings", "--project", "svc", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []

    def fake(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        calls.append((name, arguments))
        return {"project_key": "svc", "run_id": "R-1", "count": 0, "offset": 0, "next_offset": None, "findings": []}

    monkeypatch.setattr(cli, "_mcp_tool", fake)
    cli.main()
    assert calls == [("agimaestro_list_findings",
                      {"project_key": "svc", "all_runs": False, "limit": 50, "offset": 0})]
    assert json.loads(capsys.readouterr().out)["count"] == 0


def test_findings_defaults_to_the_only_registered_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["findings", "--json"])
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('only', 'Only', ?, 'ag-1')", (str(tmp_path / "repo"),))
        conn.commit()
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append(arguments) or {"findings": []})
    cli.main()
    assert calls[0]["project_key"] == "only"


def test_findings_without_a_project_and_several_registered_is_an_error(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["findings", "--json"])
    with connect(db) as conn:
        for key in ("one", "two"):
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES(?, ?, ?, 'ag-1')", (key, key, str(tmp_path / key)))
        conn.commit()
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: pytest.fail("nothing may be listed"))
    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()
    # A missing project that nothing can resolve is a usage error (2), and the line lists the keys to choose from.
    assert raised.value.code == 2 and "--project" in str(raised.value)
    assert "one, two" in str(raised.value)


def test_context_calls_the_get_context_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["context", "--project", "svc", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append((name, arguments)) or {
        "project": {"project_key": "svc"}, "latest_run": None, "finding_counts": {}, "recent_history": []})
    cli.main()
    assert calls == [("agimaestro_get_context", {"project_key": "svc", "history_limit": 50})]
    assert json.loads(capsys.readouterr().out)["project"]["project_key"] == "svc"


def test_execution_step_calls_the_update_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["execution", "step", "--project", "svc", "--exec-id", "EXEC-1",
                                 "--finding-id", "F-1", "--action", "begin", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append((name, arguments)) or {
        "exec_id": "EXEC-1", "finding_id": "F-1", "status": "RUNNING"})
    cli.main()
    assert calls == [("agimaestro_update_finding_execution",
                      {"project_key": "svc", "exec_id": "EXEC-1", "finding_id": "F-1", "action": "begin"})]
    assert json.loads(capsys.readouterr().out)["status"] == "RUNNING"


def test_execution_finalize_calls_the_finalize_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["execution", "finalize", "--project", "svc", "--exec-id", "EXEC-1",
                                 "--integration-test-passed", "true", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append((name, arguments)) or {
        "exec_id": "EXEC-1", "project_key": "svc", "run_id": "R-1", "status": "COMPLETED"})
    cli.main()
    assert calls == [("agimaestro_finalize_execution",
                      {"project_key": "svc", "exec_id": "EXEC-1", "integration_test_passed": True})]
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"


def test_execution_finalize_requires_a_boolean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["execution", "finalize", "--project", "svc", "--exec-id", "EXEC-1",
                                 "--integration-test-passed", "maybe"])
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2  # argparse: a usage error


def test_execute_approved_start_only_with_an_approval_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "svc", "--start-only",
                                 "--approval-id", "APPR-1", "--json"])
    resolved: list[dict[str, Any]] = []
    started: list[dict[str, Any]] = []

    def fake_resolve(db_path: Path, app_home: Path, project_key: str, **kwargs: Any) -> tuple[str, dict[str, Any]]:
        resolved.append({"project_key": project_key, **kwargs})
        return "agya_token_1", {"mode": "human_terminal", "approval_id": "APPR-1"}

    def fake_start(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        started.append(kwargs)
        return {"exec_id": "EXEC-1", "project_key": "svc", "run_id": "R-1", "worktree_path": "wt",
                "base_commit": "abc", "approved_finding_ids": ["F-1"], "isolation": {}}

    monkeypatch.setattr(cli, "resolve_execution_approval", fake_resolve)
    monkeypatch.setattr(cli, "start_isolated_execution", fake_start)
    monkeypatch.setattr(cli, "execute_approved_findings",
                        lambda *args, **kwargs: pytest.fail("--start-only must not run the fixes"))
    cli.main()

    assert resolved == [{"project_key": "svc", "approval_token": None, "approval_id": "APPR-1",
                         "auto_approve": False, "run_id": None, "jsonl_path": cli.JSONL_PATH}]
    assert "chat_approved" not in resolved[0]  # the CLI never approves in a chat
    assert started[0]["approval_token"] == "agya_token_1"
    document = json.loads(capsys.readouterr().out)
    assert document["exec_id"] == "EXEC-1" and document["approval"]["approval_id"] == "APPR-1"


def test_execute_approved_accepts_at_most_one_authorization_form(tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "svc", "--start-only",
                                 "--approval-id", "APPR-1", "--auto-approve"])
    monkeypatch.setattr(cli, "resolve_execution_approval",
                        lambda *args, **kwargs: pytest.fail("argparse must refuse the combination"))
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2


def test_status_json_prints_the_get_status_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["status", "--project", "svc", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append((name, arguments)) or {
        "projects": [], "disk": {}, "recent_events": [], "quality_metrics": {}, "verification_queue": {}})
    cli.main()
    assert calls == [("agimaestro_get_status", {"project_key": "svc"})]
    assert json.loads(capsys.readouterr().out)["projects"] == []


# --- the SARIF report (ADR 0016 §1) --------------------------------------------------------------------------------


def test_report_export_prints_the_sarif_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["report", "export", "--run", "R-1", "--format", "sarif", "--json"])
    calls: list[tuple[str, bool]] = []

    def fake(db_path: Path, run_id: str, *, include_advisories: bool = False) -> dict[str, Any]:
        calls.append((run_id, include_advisories))
        return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []}

    monkeypatch.setattr("agi_maestro.sarif.build_sarif", fake)
    cli.main()
    assert calls == [("R-1", False)]
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


def test_report_export_writes_out_and_prints_the_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "out" / "run.sarif"
    _cli(tmp_path, monkeypatch, ["report", "export", "--run", "R-1", "--out", str(target), "--json"])
    monkeypatch.setattr("agi_maestro.sarif.build_sarif",
                        lambda *args, **kwargs: {"$schema": "s", "version": "2.1.0", "runs": []})
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"path": str(target.resolve())}
    assert json.loads(target.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_report_upload_is_human_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "R-1", "--repo", "owner/name"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr("agi_maestro.sarif.preflight_upload",
                        lambda *args, **kwargs: pytest.fail("nothing may be checked without a terminal"))
    with pytest.raises(NeedsHuman) as raised:
        cli.main()
    assert raised.value.code == 3


# --- the text commands that gained `--json` -----------------------------------------------------------------------


def test_init_json_prints_one_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["init", "--json"])
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "INITIALIZED" and document["database"].endswith("agi-maestro.db")


def test_generate_report_json_prints_the_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "review-report.md"
    _cli(tmp_path, monkeypatch, ["generate-report", "--project", "svc", "--run-id", "R-1",
                                 "--output", str(out), "--json"])
    monkeypatch.setattr(cli, "generate_review_report", lambda *args, **kwargs: "the report")
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"path": str(out.resolve())}


def test_generate_verification_prompt_json_prints_the_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["generate-verification-prompt", "--run-id", "R-1", "--json"])
    monkeypatch.setattr(cli, "build_verification_prompt", lambda *args, **kwargs: "verify this")
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"prompt": "verify this"}


def test_publish_report_json_prints_one_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["publish-report", "--project", "svc", "--run-id", "R-1",
                                 "--findings-json", "[]", "--json"])
    monkeypatch.setattr(cli, "ingest_findings", lambda *args, **kwargs: {
        "unique_in_run": 0, "verification_run_id": "VR-1", "verification_job_id": "JOB-1"})
    monkeypatch.setattr(cli, "generate_review_report", lambda *args, **kwargs: "the report")
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "VERIFICATION_PENDING" and document["verification_run_id"] == "VR-1"


def test_dispatch_json_prints_the_skip_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["dispatch", "--project", "svc", "--json"])
    monkeypatch.setattr(cli, "dispatch", lambda *args, **kwargs: {
        "status": "SKIPPED", "reason": "ACTIVE_RUN", "run_id": "R-1"})
    cli.main()
    assert json.loads(capsys.readouterr().out)["reason"] == "ACTIVE_RUN"
# --- `restore`, and the `verify-backup` restore target it replaces (ADR 0005) ----------------------------------------

def _backup_of(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A working database with one project, its verified backup, and the CLI pointed at both."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('live', 'Live', '/repo/live', 'ag-live')")
        conn.commit()
    backup = db_module.backup_database(db, backup_dir=tmp_path / "backups" / "database")
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    return db, backup


def test_restore_runs_before_initialize_and_repairs_a_corrupt_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A corrupt database is exactly the state `initialize` refuses, so the command runs before it."""
    db, backup = _backup_of(tmp_path, monkeypatch)
    db.write_bytes(b"this is not a database at all" * 100)
    monkeypatch.setattr(sys, "argv", ["cli.py", "restore", "--file", str(backup), "--json"])
    monkeypatch.setattr(cli, "_require_typed_confirmation", lambda expected, question: "the-owner")
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda home: None)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["restored"] is True and document["backup"] == str(backup)
    assert document["damaged"] and Path(document["damaged"]).name.startswith("damaged-")
    assert cli.check_database_integrity(db)["ok"] is True


def test_restore_is_human_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, backup = _backup_of(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", "restore", "--file", str(backup), "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(cli, "restore_database",
                        lambda *args, **kwargs: pytest.fail("nothing may be replaced without a terminal"))
    before = db.read_bytes()

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert db.read_bytes() == before


def test_restore_refuses_while_the_engine_runs_and_names_the_command_that_stops_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, backup = _backup_of(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", "restore", "--file", str(backup), "--json"])
    monkeypatch.setattr(cli, "_require_typed_confirmation", lambda expected, question: "the-owner")
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda home: {"pid": 4242})
    monkeypatch.setattr(cli, "restore_database",
                        lambda *args, **kwargs: pytest.fail("nothing may be replaced while the Engine runs"))

    with pytest.raises(Refused) as raised:
        cli.main()

    assert raised.value.code == 4
    assert "engine stop" in str(raised.value)


def test_verify_backup_refuses_the_live_database_and_points_at_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, backup = _backup_of(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", "verify-backup", "--file", str(backup),
                                      "--restore-to", str(db), "--json"])
    monkeypatch.setattr(cli, "verify_backup_document",
                        lambda *args, **kwargs: pytest.fail("the live database is never a verify-backup target"))
    before = db.read_bytes()

    with pytest.raises(Refused) as raised:
        cli.main()

    assert raised.value.code == 4
    assert "agimaestro restore" in str(raised.value)
    assert db.read_bytes() == before


def test_docs_cli_lists_restore_as_a_human_only_command() -> None:
    """The command inventory and the human-only table name `restore`, which is what makes it findable (docs/cli.md)."""
    cli_doc = (Path(__file__).resolve().parents[1] / "docs" / "cli.md").read_text(encoding="utf-8")
    assert "`recover`, `backup`, `restore`, `verify-backup`, `integrity-check`" in cli_doc
    human_only = cli_doc.split("## Human-only commands", 1)[1]
    assert "| `restore` |" in human_only
    detailed = cli_doc.split("- **`restore [--file BACKUP] [--json]`**", 1)[1].split("- **", 1)[0]
    assert "typed confirmation" in detailed and "engine stop" in detailed


# --- hidden commands, and the console a Windows terminal really is -------------------------------------------------

def _parser_for(parser: argparse.ArgumentParser, *names: str) -> argparse.ArgumentParser:
    """One parser by the words that select it: `_parser_for(root, "schedule")` reads its help text."""
    current = parser
    for name in names:
        current = next(action for action in current._actions
                       if isinstance(action, argparse._SubParsersAction)).choices[name]
    return current


def test_a_hidden_command_prints_no_help_row() -> None:
    """`add_parser(help=argparse.SUPPRESS)` printed the literal `==SUPPRESS==`: a hidden command has no help row."""
    parser = cli.build_parser()

    root_help = parser.format_help()
    assert "SUPPRESS" not in root_help
    for name in ("deliver", "_launch", "_job", "_restart"):
        assert not any(line.strip().startswith(name) for line in root_help.splitlines()), name
    for group, name in (("schedule", "remove"), ("jobs", "enqueue-selftest")):
        group_help = _parser_for(parser, group).format_help()
        assert "SUPPRESS" not in group_help
        assert not any(line.strip().startswith(name) for line in group_help.splitlines()), (group, name)


class _LegacyConsole:
    """A Windows console or pipe on a legacy code page: a character it cannot encode raises, as `sys.stdout` does."""

    encoding = "cp437"
    errors = "strict"

    def __init__(self) -> None:
        self.written: list[str] = []

    def write(self, text: str) -> int:
        text.encode(self.encoding)  # the em dash of a report raises here, exactly as the real stream does
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        pass


def test_a_stream_that_cannot_encode_a_character_replaces_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """An em dash on a legacy code page is a `?`, never a `UnicodeEncodeError` that turns an answer into exit 1."""
    from agi_maestro.telemetry import write_console

    console = _LegacyConsole()
    monkeypatch.setattr(sys, "stdout", console)

    write_console("a \u2014 b")

    assert console.written == ["a ? b\n"]


def test_json_with_a_non_ascii_value_prints_on_a_legacy_console(monkeypatch: pytest.MonkeyPatch) -> None:
    console = _LegacyConsole()
    monkeypatch.setattr(sys, "stdout", console)

    cli._print_json({"title": "the check \u2014 and its result"})

    assert console.written and "the check" in console.written[-1]
    assert "\u2014" not in console.written[-1]


def test_the_cli_reconfigures_the_streams_to_replace_unencodable_characters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Reconfigurable(_LegacyConsole):
        def reconfigure(self, *, errors: str | None = None, **kwargs: Any) -> None:
            self.errors = errors or self.errors

    console = _Reconfigurable()
    monkeypatch.setattr(sys, "stdout", console)
    monkeypatch.setattr(sys, "stderr", console)

    cli._configure_console_streams()

    assert console.errors == "replace"


# --- `--project` and `--run-id` are resolved when the program can know them (docs/cli.md) ---------------------------

def test_the_bare_command_sends_a_waiting_proposal_to_the_command_that_shows_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`status` prints no proposal, so naming it left the reader with nothing to find."""
    db = _cli(tmp_path, monkeypatch, [])
    _project(db, tmp_path, "svc")
    monkeypatch.setattr(cli, "advisor_settings", lambda: argparse.Namespace(backend="claude"))
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state",
                        lambda *args, **kwargs: {"pid": 1, "version": "1.0.0"})
    monkeypatch.setattr("agi_maestro.model_routing_proposals.pending_proposal", lambda db_path: {"version_id": "v"})

    cli.main()

    out = capsys.readouterr().out
    assert "Waiting for you: a routing-table proposal to approve" in out
    assert "Next: `agimaestro models proposal show`" in out


def test_an_audit_that_could_not_start_says_why_and_names_no_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, [])

    def boom(project_key: str, **_kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "dispatch", boom)
    monkeypatch.setattr(cli, "_resumable_verification_run", lambda project_key: None)
    monkeypatch.setattr(cli, "_weekly_gate", lambda project_key, manual=False, **kwargs: None)

    summary = cli.scheduled_audit("svc")

    assert summary["result"] == "PRIMARY_FAILED" and summary["primary"]["error"] == "boom"
    text = cli_text.format_audit(summary)
    assert "shows the run" not in text and "No run was started" in text


def test_status_of_a_mistyped_project_says_the_key_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["status", "--project", "typo"])
    _project(db, tmp_path, "svc")

    with pytest.raises(cli_exit.Usage, match="Project 'typo' is not registered. Registered projects: svc."):
        cli.main()

    assert "No registered projects" not in capsys.readouterr().out


def _project_ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], key: str,
                   *, enabled: bool = True) -> Path:
    """A throw-away database with one registered project, whose repository is a real directory."""
    db = _cli(tmp_path, monkeypatch, argv)
    repo = tmp_path / key
    repo.mkdir(exist_ok=True)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled) "
                     "VALUES(?, ?, ?, 'ag-1', ?)", (key, key, str(repo), 1 if enabled else 0))
        conn.commit()
    return db


def test_project_is_the_one_that_contains_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`project-settings show` names a project on the command line today; the repository we stand in answers it."""
    db = _cli(tmp_path, monkeypatch, ["project-settings", "show"])
    for key in ("alpha", "beta"):
        repo = tmp_path / key
        (repo / "src").mkdir(parents=True)
        with connect(db) as conn:
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES(?, ?, ?, 'ag-1')", (key, key, str(repo)))
            conn.commit()
    monkeypatch.chdir(tmp_path / "beta" / "src")

    cli.main()

    captured = capsys.readouterr()
    assert "Settings of 'beta'" in captured.out
    assert "Project: beta" in captured.err  # on stderr: stdout carries the answer


def test_project_is_the_only_registered_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    _project_ready(tmp_path, monkeypatch, ["project-settings", "show"], "only")
    monkeypatch.chdir(tmp_path)

    cli.main()

    captured = capsys.readouterr()
    assert "Settings of 'only'" in captured.out
    assert "Project: only" in captured.err


def test_a_missing_project_with_several_registered_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["project-settings", "show"])
    for key in ("alpha", "beta"):
        with connect(db) as conn:
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES(?, ?, ?, 'ag-1')", (key, key, str(tmp_path / key)))
            conn.commit()
    monkeypatch.chdir(tmp_path)

    with pytest.raises(cli_exit.Usage) as raised:
        cli.main()

    assert raised.value.code == 2
    assert "alpha, beta" in str(raised.value) and "--project" in str(raised.value)


def test_a_disabled_project_is_never_chosen_for_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project_ready(tmp_path, monkeypatch, ["project-settings", "show"], "off", enabled=False)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(cli_exit.Usage):
        cli.main()


def test_read_only_commands_resolve_the_latest_reviewable_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _project_ready(tmp_path, monkeypatch, ["report", "export", "--json"], "svc")
    with connect(db) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                     "VALUES('R-9', 'svc', 'READY_FOR_REVIEW', 'abc', 'th')")
        conn.commit()
    calls: list[str] = []
    monkeypatch.setattr("agi_maestro.sarif.build_sarif",
                        lambda db_path, run_id, **kwargs: calls.append(run_id) or {
                            "$schema": "s", "version": "2.1.0", "runs": []})
    monkeypatch.chdir(tmp_path / "svc")

    cli.main()

    captured = capsys.readouterr()
    assert calls == ["R-9"]
    assert "Run: R-9" in captured.err
    assert json.loads(captured.out)["version"] == "2.1.0"


def _open_verification(db: Path, run_id: str, status: str, *, verification_status: str = "RUNNING",
                       started_at: str = "2026-01-01T00:00:00+00:00") -> None:
    """One audit run of the project with a verification run in ``verification_status``."""
    with connect(db) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, started_at) "
                     "VALUES(?, 'svc', ?, 'abc', 'th', ?)", (run_id, status, started_at))
        conn.execute(
            "INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id, "
            "base_commit_sha, status, idempotency_key) VALUES(?, ?, 'svc', 'SNAP-1', 'abc', ?, ?)",
            (f"VR-{run_id}", run_id, verification_status, f"IK-{run_id}"),
        )
        conn.commit()


def test_a_verification_command_never_targets_a_finalized_run_of_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`generate-verification-prompt` reads a run that is being verified, not the newest report waiting for review.

    A project keeps one `PARTIAL` report whose verification was finalized long ago, and the audit being verified right
    now has no report waiting for review. The verification command must name the second one: a prompt for the run
    whose verification is answered is useless, and the verification run id the caller passes belongs to the other one.
    """
    db = _project_ready(tmp_path, monkeypatch, ["generate-verification-prompt", "--json"], "svc")
    _open_verification(db, "R-OLD", "PARTIAL", verification_status="FINALIZED")
    _open_verification(db, "R-NEW", "VERIFICATION_RUNNING", started_at="2026-02-01T00:00:00+00:00")
    calls: list[str] = []
    monkeypatch.setattr(cli, "build_verification_prompt",
                        lambda db_path, **kwargs: calls.append(kwargs["audit_run_id"]) or "verify this")
    monkeypatch.chdir(tmp_path / "svc")

    cli.main()

    captured = capsys.readouterr()
    assert calls == ["R-NEW"]
    assert "Run: R-NEW" in captured.err
    assert json.loads(captured.out) == {"prompt": "verify this"}


def test_a_verification_command_resolves_the_only_run_that_has_a_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """With no report waiting for review at all, the open verification is still an answer: it is found, not refused."""
    db = _project_ready(tmp_path, monkeypatch, ["generate-verification-prompt", "--json"], "svc")
    _open_verification(db, "R-DONE", "COMPLETED", verification_status="FINALIZED")
    _open_verification(db, "R-NEW", "VERIFICATION_PENDING", verification_status="PENDING",
                       started_at="2026-02-01T00:00:00+00:00")
    calls: list[str] = []
    monkeypatch.setattr(cli, "build_verification_prompt",
                        lambda db_path, **kwargs: calls.append(kwargs["audit_run_id"]) or "verify this")
    monkeypatch.chdir(tmp_path / "svc")

    cli.main()

    assert calls == ["R-NEW"]
    assert "Run: R-NEW" in capsys.readouterr().err


def test_a_verification_command_with_no_open_verification_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing to verify there is no run to guess: the command says so and exits 2, like a missing `--project`."""
    db = _project_ready(tmp_path, monkeypatch, ["verification-context", "--verification-run-id", "VR-1", "--json"],
                        "svc")
    # A run whose verification is over, and the run whose verification would have been the answer.
    _open_verification(db, "R-OLD", "COMPLETED", verification_status="FINALIZED")
    monkeypatch.chdir(tmp_path / "svc")

    with pytest.raises(cli_exit.Usage) as raised:
        cli.main()

    assert raised.value.code == 2
    assert "'svc'" in str(raised.value) and "--run-id" in str(raised.value)


def test_a_command_that_approves_keeps_its_run_explicit() -> None:
    """`publish-report` writes a run's findings: guessing "the latest" there would act on the wrong one."""
    with pytest.raises(SystemExit) as raised:
        cli.build_parser().parse_args(["publish-report", "--project", "svc"])
    assert raised.value.code == 2


def test_findings_show_prints_one_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    from agi_maestro import finding_detail

    _cli(tmp_path, monkeypatch, ["findings", "show", "SEC-SQLI-001", "--json"])
    calls: list[str] = []

    def fake(db_path: Path, finding_id: str) -> dict[str, Any]:
        calls.append(finding_id)
        return {"finding_id": "SEC-SQLI-001", "title": "SQL injection", "severity": "HIGH",
                "verification_status": "VERIFIED", "file_pointer": {"path": "src/db.py", "line_start": 42}}

    monkeypatch.setattr(finding_detail, "finding_document", fake)

    cli.main()

    assert calls == ["SEC-SQLI-001"]
    assert json.loads(capsys.readouterr().out)["finding_id"] == "SEC-SQLI-001"


def test_findings_show_without_an_id_lists_the_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["findings", "show", "--project", "svc", "--json"])
    calls: list[str] = []
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: calls.append(name) or {"findings": []})

    cli.main()

    assert calls == ["agimaestro_list_findings"]
    assert json.loads(capsys.readouterr().out)["findings"] == []


# --- a document a person reads, and the exact JSON a script reads --------------------------------------------------

def test_quality_report_prints_text_without_json_and_the_document_with_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    document = {"run_count": 1, "summary": {"total_primary_candidates": 4, "confirmed_findings": 3,
                                            "avg_finding_precision": 0.75}, "history": []}
    _cli(tmp_path, monkeypatch, ["quality-report", "--project", "svc"])
    monkeypatch.setattr(cli, "get_quality_report", lambda *args, **kwargs: dict(document))

    cli.main()

    text = capsys.readouterr().out
    assert "Quality of the last 1 finalized run(s)" in text
    assert "precision 0.75" in text
    assert not text.lstrip().startswith("{")
    assert "Next:" in text

    monkeypatch.setattr(sys, "argv", ["cli.py", "quality-report", "--project", "svc", "--json"])
    cli.main()
    assert json.loads(capsys.readouterr().out) == document


def test_findings_prints_a_table_without_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["findings", "--project", "svc"])
    monkeypatch.setattr(cli, "_mcp_tool", lambda name, arguments: {
        "project_key": "svc", "run_id": "R-1", "count": 1, "offset": 0, "next_offset": None,
        "findings": [{"finding_id": "SEC-SQLI-001", "severity": "HIGH", "verification_status": "VERIFIED",
                      "check_id": "SEC-SQLI", "file_path": "src/db.py", "line_start": 42,
                      "title": "SQL injection in the login query"}]})

    cli.main()

    text = capsys.readouterr().out
    assert "SEC-SQLI-001" in text and "src/db.py:42" in text
    assert "severity" in text and "where" in text
    assert not text.lstrip().startswith("{")


def test_the_apply_policy_check_prints_a_summary_without_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _project_ready(tmp_path, monkeypatch, ["apply-policy", "check", "--project", "svc", "--run-id", "R-1"], "svc")
    monkeypatch.setattr("agi_maestro.apply_policy.evaluate", lambda conn, project, run: {
        "project_key": project, "run_id": run, "eligible": False,
        "reasons": ["auto-approval is disabled (policy: default)"], "policy_source": "default",
        "policy_hash": "abcdef0123456789", "policy": {}, "auto_approvals_last_24h": 0, "findings": [],
        "warnings": []})

    cli.main()

    text = capsys.readouterr().out
    assert "R-1" in text and "would not auto-approve" in text
    assert "auto-approval is disabled (policy: default)" in text
    assert not text.lstrip().startswith("{")


def test_project_settings_show_prints_the_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    _project_ready(tmp_path, monkeypatch, ["project-settings", "show", "--project", "svc"], "svc")

    cli.main()

    text = capsys.readouterr().out
    assert "Settings of 'svc'" in text
    assert "approval mode" in text and "delivery mode" in text
    assert not text.lstrip().startswith("{")


def test_integrity_check_prints_a_line_and_keeps_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["integrity-check"])

    cli.main()

    text = capsys.readouterr().out
    assert text.startswith("Database integrity: ok")
    assert not text.lstrip().startswith("{")

    monkeypatch.setattr(sys, "argv", ["cli.py", "integrity-check", "--json"])
    cli.main()
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_audit_now_that_fails_prints_a_line_naming_the_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["audit-now", "--project", "svc"])
    _project(db, tmp_path, "svc")
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "svc", "result": "PRIMARY_FAILED",
        "primary": {"status": "FAILED", "error": "RuntimeError: the agent CLI is missing"}})

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.ERROR
    text = capsys.readouterr().out
    assert "Audit of 'svc': PRIMARY_FAILED" in text
    assert "the agent CLI is missing" in text
    assert not text.lstrip().startswith("{")


def test_audit_now_with_an_unknown_project_prints_one_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["audit-now", "--project", "nope"])
    _project(db, tmp_path, "svc")
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: pytest.fail("nothing may start"))

    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()

    message = str(raised.value)
    assert raised.value.code == cli_exit.ERROR
    assert "Project 'nope' is not registered" in message
    assert "svc" in message  # the registered keys, so the user can pick one
    assert "RuntimeError" not in message


def test_model_route_prints_the_decision_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    class _Decision:
        def to_dict(self) -> dict[str, Any]:
            return {"selected_model": "vibe:glm-5-3", "reasoning_level": "medium",
                    "task_type": "ROUTINE_VERIFICATION", "task_risk": "ROUTINE", "routing_status": "READY",
                    "is_blocked": False, "blocked_reason": None, "decision_reason": "the first STANDARD candidate",
                    "is_cross_model_required": True, "is_preliminary": False, "policy_version": "1.0.0",
                    "repair_writable_dispatch_enabled": False, "routing_tier": "STANDARD", "backend": "vibe",
                    "routing_table_version": "V-3", "alternatives": ["codex:gpt-5-2"]}

    _cli(tmp_path, monkeypatch, ["model-route"])
    monkeypatch.setattr(cli, "route_model", lambda request, db_path=None: _Decision())

    cli.main()

    text = capsys.readouterr().out
    assert "vibe:glm-5-3" in text and "STANDARD" in text and "V-3" in text
    assert "Next:" in text and not text.lstrip().startswith("{")


def test_model_status_prints_the_router_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    class _Adapter:
        def discover_executable(self) -> None:
            return None

    from agi_maestro.model_registry import RoutingTableError

    def no_table() -> None:
        raise RoutingTableError("no routing table is active")

    _cli(tmp_path, monkeypatch, ["model-status"])
    monkeypatch.setattr(cli, "AntigravityCliAdapter", _Adapter)
    monkeypatch.setattr(cli, "get_active_routing_table", no_table)
    monkeypatch.setattr(cli, "approved_model_slugs", lambda: [])
    monkeypatch.setattr(cli, "discover_dispatch_backends", lambda: [])

    cli.main()

    text = capsys.readouterr().out
    assert "Model router" in text and "routing table" in text
    assert "unavailable" in text  # the table error is a line, not a JSON block
    assert not text.lstrip().startswith("{")


def test_schedule_status_prints_the_old_task_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "status"])
    monkeypatch.setattr("agi_maestro.weekly_scheduler.uses_windows_task", lambda home: True)
    monkeypatch.setattr("agi_maestro.weekly_scheduler.status", lambda: {
        "installed": True, "state": "Ready", "last_run": "2026-12-21 04:00", "last_result": 267009,
        "next_run": "2026-12-28 04:00"})

    cli.main()

    text = capsys.readouterr().out
    assert "old weekly Windows task" in text
    assert "last result: running (267009)" in text
    assert not text.lstrip().startswith("{")


def test_verifier_status_prints_the_queue_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["verifier-status", "--project", "svc"])
    monkeypatch.setattr(cli, "get_verifier_worker_status", lambda *args, **kwargs: {
        "projects": [{"project_key": "svc"}], "queue_counts": {"PENDING": 2},
        "jobs": [{"job_id": "JOB-1", "project_key": "svc", "status": "PENDING", "lease_owner": None,
                  "created_at": "2026-12-20T10:00:00+00:00"}]})

    cli.main()

    text = capsys.readouterr().out
    assert "Projects with a verifier: 1" in text
    assert "PENDING" in text and "JOB-1" in text
    assert not text.lstrip().startswith("{")


def test_backup_prints_the_copy_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["backup"])

    cli.main()

    text = capsys.readouterr().out
    assert "Backup verified" in text
    assert "file:" in text and ".db" in text
    assert not text.lstrip().startswith("{")


def test_recover_prints_the_pass_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["recover", "--no-backup"])

    cli.main()

    text = capsys.readouterr().out
    assert text.startswith("Health and recovery")
    assert "integrity" in text
    assert not text.lstrip().startswith("{")


def test_models_overview_does_not_ask_for_a_measurement_before_work() -> None:
    """ADR 0024: the table comes from `models setup` and the advisor's review; measuring is optional, never a gate."""
    text = cli._format_models_overview({
        "routing_table": {"version": "V-1", "source": "AGY", "host": "antigravity", "candidates": {}},
        "table_health": {"status": "OK", "tiers": []},
        "catalog": {"backend": "agy", "model_count": 3, "last_status": "OK"},
        "proposal": None,
        "measurements": {},
        "setup": {},
    })

    assert "no model measured yet" not in text
    assert "run `agimaestro models measure`" not in text
    assert "`agimaestro models setup`" in text
    assert "models measure` only adds numbers" in text


def test_models_evidence_show_prints_the_numbers_in_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    from agi_maestro import model_evidence

    _cli(tmp_path, monkeypatch, ["models", "evidence", "--show"])
    monkeypatch.setattr(model_evidence, "current_evidence", lambda db_path, **kwargs: {
        "index": {"gemini-4-hydrogen-high": {"value": 72, "reported_by": "example", "read_by": "program"}},
        "security": {"gemini-4-hydrogen": {"SWE-bench": 81.5}}, "report_ids": ["REP-1"],
        "latest_report": {"report_id": "REP-1", "status": "COMPLETED", "created_at": "2026-12-20T10:00:00+00:00"}})

    cli.main()

    text = capsys.readouterr().out
    assert "Published evidence in use" in text and "REP-1" in text
    assert "gemini-4-hydrogen-high" in text and "72" in text
    assert "SWE-bench" in text
    assert not text.lstrip().startswith("{")


# --- the front door: `--help`, the bare command and a typo ----------------------------------------------------------

def test_a_project_that_is_one_of_two_alternatives_stays_required() -> None:
    """`schedule set` names its target as `--project P` or `--global NAME`: nothing may fill the first one in."""
    args = cli.build_parser().parse_args(["schedule", "set", "--global", "model_sync", "--cron", "0 4 * * 1"])
    assert args.global_schedule == "model_sync" and args.project is None
    assert getattr(args, "_project_optional", None) is None
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["schedule", "set", "--cron", "0 4 * * 1"])


def test_the_help_groups_the_commands_and_keeps_the_usage_line_short() -> None:
    help_text = cli.build_parser().format_help()

    for title in ("START HERE", "AUDITS AND FINDINGS", "FIXES", "MODELS AND THE ADVISOR", "THE ENGINE", "UPKEEP",
                  "INTEGRATIONS"):
        assert title in help_text, title
    usage = help_text.splitlines()[0]
    assert "audit-now" not in usage  # the usage line names no command: the table does
    assert len(usage) < 80
    assert "MORE" not in help_text  # every visible command is in a group of its own


def test_every_visible_command_is_grouped() -> None:
    """A command with a help row is in a group; a hidden one has no row at all."""
    parser = cli.build_parser()
    rows = cli._subparsers_action(parser)._choices_actions
    visible = sorted(row.dest for row in rows if not isinstance(row, cli._CommandGroupHeading))
    grouped = sorted(name for _title, names in cli.COMMAND_GROUPS for name in names)
    assert visible == grouped
    for hidden in ("deliver", "_launch", "_job", "_restart"):
        assert hidden not in visible


def test_no_arguments_prints_a_short_status_and_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, [])

    cli.main()  # no SystemExit: the bare command is not an error

    text = capsys.readouterr().out
    assert "AGI Maestro" in text
    assert "Engine: not running" in text
    assert "Projects: 0 registered, 0 enabled" in text
    assert "Next:" in text


def test_the_bare_command_creates_no_database_and_names_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`setup` is what makes a database: the first screen reads one, and says which command makes it.

    The bare command used to call `initialize`, so merely looking at the program created and migrated its database.
    """
    db = tmp_path / "database" / "agi-maestro.db"
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py"])

    cli.main()  # no SystemExit: the bare command is not an error

    assert not db.exists(), "the first screen must not create the database"
    out = capsys.readouterr().out
    assert "Database: not set up yet" in out
    assert "`agimaestro setup`" in out


def test_the_bare_command_reads_an_older_database_and_says_the_next_command_updates_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A database an older release wrote is read, never migrated: the screen says the next command updates it."""
    db = _cli(tmp_path, monkeypatch, [])
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc', 'svc', ?, 'ag-1')", (str(tmp_path / "svc"),))
        conn.execute("PRAGMA user_version = 3")
        conn.commit()

    cli.main()

    out = capsys.readouterr().out
    assert "Projects: 1 registered, 1 enabled" in out
    assert "schema 3 is older than this program's" in out and "next command updates it" in out
    with connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3, "the first screen must not migrate"


def test_an_unknown_command_suggests_the_closest_one(
    capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _cli(tmp_path, monkeypatch, ["audit-noww"])

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 2
    err = capfd.readouterr().err
    assert "audit-noww" in err and "did you mean 'audit-now'?" in err
    assert "choose from" not in err  # the 60-name list is not the answer


@pytest.mark.parametrize(("typed", "meant"), [
    ("start", "engine start"), ("list", "status"), ("projects", "status"), ("audit", "audit-now"), ("UI", "gui"),
    ("version", "--version"), ("staus", "status"),
])
def test_what_a_new_user_types_first_names_the_command_it_means(
    capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, typed: str, meant: str
) -> None:
    _cli(tmp_path, monkeypatch, [typed])

    with pytest.raises(SystemExit):
        cli.main()

    assert f"did you mean '{meant}'?" in capfd.readouterr().err


def test_a_word_like_no_command_gets_no_guess(
    capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _cli(tmp_path, monkeypatch, ["enlist"])  # `register` shares a few letters with it, and nothing else

    with pytest.raises(SystemExit):
        cli.main()

    err = capfd.readouterr().err
    assert "unknown command 'enlist'" in err and "did you mean" not in err


def test_every_hint_is_a_word_the_program_does_not_know_and_names_one_it_does() -> None:
    parser = cli.build_parser()
    commands = cli._subparsers_action(parser).choices
    for typed, meant in cli._COMMAND_HINTS.items():
        assert typed not in commands, typed
        if meant.startswith("--"):
            assert meant in parser._option_string_actions, meant
            continue
        command, *rest = meant.split()
        assert command in commands, meant
        assert not rest or rest[0] in next(
            action.choices for action in commands[command]._actions if not action.option_strings and action.choices
        ), meant


def test_the_bare_command_sends_a_new_installation_to_setup_before_its_first_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any command creates the database, so "no project yet" came before "no advisor yet" for whoever looked around."""
    _cli(tmp_path, monkeypatch, [])
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda *args, **kwargs: None)

    monkeypatch.setattr(cli, "advisor_settings", lambda: argparse.Namespace(backend=""))
    cli.main()
    assert "Next: `agimaestro setup`" in capsys.readouterr().out

    monkeypatch.setattr(cli, "advisor_settings", lambda: argparse.Namespace(backend="claude"))
    cli.main()
    assert "Next: `agimaestro gui`" in capsys.readouterr().out

