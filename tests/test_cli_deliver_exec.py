"""`execute-approved --deliver-exec`: the parser refuses the impossible combinations and the dispatch delivers.

`cli.py` builds the parser in `build_parser()` and `main()` runs one command, so every test patches `cli.DB_PATH`,
`cli.APP_HOME` and `sys.argv` and calls `cli.main()` (the pattern of `tests/test_cli_agents.py`).
`executor.deliver_finalized_execution` is faked: no test sets up a real execution.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli
from agi_maestro.db import connect, initialize


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _forbid(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        pytest.fail(f"{name} must not run")

    monkeypatch.setattr(cli, name, fail)


def test_deliver_exec_with_an_approval_token_is_rejected_by_argparse(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "p", "--approval-token", "TOKEN-1",
                                 "--deliver-exec", "EXEC-1"])
    _forbid(monkeypatch, "deliver_finalized_execution")
    _forbid(monkeypatch, "start_isolated_execution")
    _forbid(monkeypatch, "execute_approved_findings")
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2  # argparse: the two options are mutually exclusive


@pytest.mark.parametrize("flag", ["--start-only", "--escalate"])
def test_deliver_exec_refuses_start_only_and_escalate(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], flag: str) -> None:
    _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "p", "--deliver-exec", "EXEC-1", flag])
    _forbid(monkeypatch, "deliver_finalized_execution")
    _forbid(monkeypatch, "start_isolated_execution")
    _forbid(monkeypatch, "execute_approved_findings")
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2  # argparse: an impossible combination is a usage error
    captured = capsys.readouterr()
    assert captured.out == ""  # nothing ran, nothing was printed on stdout
    assert "--deliver-exec cannot be combined with --start-only, --escalate or --background." in captured.err


def test_execute_approved_without_an_approval_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # No token, no id, no policy: the command looks for the project's latest human approval and finds none.
    db = _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "p"])
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p', 'P', ?, 'ag-1')", (str(tmp_path / "repo"),))
        conn.commit()
    _forbid(monkeypatch, "deliver_finalized_execution")
    _forbid(monkeypatch, "start_isolated_execution")
    _forbid(monkeypatch, "execute_approved_findings")
    with pytest.raises(PermissionError, match="No approval"):
        cli.main()
    assert capsys.readouterr().out == ""


def test_deliver_exec_calls_the_executor_and_prints_its_result(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["execute-approved", "--project", "p", "--deliver-exec", "EXEC-1"])
    result = {"branch": "audit-fix/run-1-abcdef01", "commit": "abc123", "files_changed": ["mod.py"]}
    calls: list[dict[str, Any]] = []

    def fake(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls.append({"db_path": db_path, **kwargs})
        return result

    monkeypatch.setattr(cli, "deliver_finalized_execution", fake)
    _forbid(monkeypatch, "start_isolated_execution")
    _forbid(monkeypatch, "execute_approved_findings")
    cli.main()
    assert calls == [{
        "db_path": db,
        "project_key": "p",
        "exec_id": "EXEC-1",
        "reports_root": tmp_path / "reports",
        "jsonl_path": cli.JSONL_PATH,
    }]
    assert json.loads(capsys.readouterr().out) == result
