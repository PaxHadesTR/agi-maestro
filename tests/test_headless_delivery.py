"""The headless path delivers like the chat path (ADR 0012 §8, §10).

``execute_approved_findings`` and ``finalize_isolated_execution`` share one finalization: the review branch, the
control-plane test run, the worktree removal and the queued delivery. ``--deliver-exec`` recovers an execution an
older version finalized without a branch. Every model call and every test run is faked; the worktree is a real git
worktree, so the branch, the commit and the removal are the real ones. ``conftest`` sets
``AGI_MAESTRO_SKIP_BACKENDS=1``, so no agent CLI runs, and ``queue_delivery`` is patched: nothing is pushed and
``gh`` is never called.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import auto_delivery, executor  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    authorize_execution,
    connect,
    ingest_findings,
    initialize,
    save_decisions,
)
from agi_maestro.executor import deliver_finalized_execution, execute_approved_findings  # noqa: E402
from agi_maestro.recovery import compute_repo_fingerprint  # noqa: E402
from agi_maestro.verification import finalize_verified_report, submit_verification_results  # noqa: E402
from test_executor_and_recovery import _create_isolated_git_repo  # noqa: E402

FIXED_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    if b == 0:\n"
    "        raise ValueError('divisor cannot be zero')\n"
    "    return a / b\n"
)
CLEAN_FORMATTER = "def greet(name: str) -> str:\n    return f'Hello, {name.strip()}'\n"


# --- fixtures ------------------------------------------------------------------------------------------


def _finding(
    finding_id: str,
    file_path: str,
    *,
    symbol: str = "divide",
    line_start: int = 4,
    line_end: int = 5,
    evidence: str = "return a / b",
    recommendation: str = "Raise ValueError when b == 0",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "fingerprint": f"fp-{finding_id.lower()}",
        "title": f"Defect {finding_id}",
        "category": "V3",
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "file_path": file_path,
        "symbol": symbol,
        "line_start": line_start,
        "line_end": line_end,
        "evidence": evidence,
        "impact": "Unhandled ZeroDivisionError crash",
        "recommendation": recommendation,
    }


def _prepare(
    tmp_path: Path,
    findings: list[dict[str, Any]],
    *,
    applied: list[str] | None = None,
    delivery_mode: str = "local",
) -> tuple[Path, str, Path, str]:
    """A real repository, a verified run and an approval for ``applied`` (every finding by default)."""
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    fingerprint = compute_repo_fingerprint(repo_dir)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(
                project_key, display_name, repo_path, antigravity_project_id,
                repo_fingerprint, min_free_mb, delivery_mode
            ) VALUES('calc', 'Calculator Repo', ?, 'proj-calc-1', ?, 1, ?)""",
            (str(repo_dir), fingerprint, delivery_mode),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES('RUN-EXEC-1', 'calc', 'DISPATCHED', ?, 'tree-clean')""",
            (head_commit,),
        )
        conn.commit()

    stats = ingest_findings(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        findings=findings,
        report_dir=tmp_path / "reports",
        repo_path=repo_dir,
    )
    verification_run_id = stats["verification_run_id"]
    results = []
    for finding in findings:
        file_lines = (repo_dir / finding["file_path"]).read_text(encoding="utf-8").splitlines()
        slice_text = "\n".join(file_lines[int(finding["line_start"]) - 1 : int(finding["line_end"])]).strip()
        excerpt = finding["evidence"] if finding["evidence"] in slice_text else slice_text
        results.append(
            {
                "candidate_finding_id": finding["finding_id"],
                "verdict": "CONFIRMED",
                "verified_severity": finding["severity"],
                "verified_confidence": finding["confidence"],
                "technical_rationale": "Independently verified against repository snapshot.",
                "source_evidence": {
                    "file_path": finding["file_path"],
                    "line_start": finding["line_start"],
                    "line_end": finding["line_end"],
                    "symbol": finding["symbol"],
                    "evidence_excerpt": excerpt,
                },
                "remediation_review": "Proposed remediation is safe.",
                "remediation_safe": True,
                "acceptance_criteria": "Unit and adversarial tests pass in isolated worktree.",
            }
        )
    submit_verification_results(
        db_path,
        audit_run_id="RUN-EXEC-1",
        verification_run_id=verification_run_id,
        verifier_conversation_id="conv-verifier-headless-001",
        verification_results=results,
    )
    finalize_verified_report(
        db_path,
        audit_run_id="RUN-EXEC-1",
        verification_run_id=verification_run_id,
    )
    wanted = applied if applied is not None else [finding["finding_id"] for finding in findings]
    save_decisions(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        decisions=[{"finding_id": finding_id, "decision": "APPLY"} for finding_id in wanted],
    )
    auth = authorize_execution(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    )
    return db_path, auth["approval_token"], repo_dir, head_commit


def _committing_fix(worktree: Path, finding: dict[str, Any], attempt: int) -> dict[str, Any]:
    """A remediation callback that edits the worktree and commits the fix, as the repair worker does."""
    body = FIXED_CALCULATOR if finding["file_path"] == "calculator.py" else CLEAN_FORMATTER
    (worktree / finding["file_path"]).write_text(body, encoding="utf-8")
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(worktree),
            "-c", "user.name=Headless Test", "-c", "user.email=headless@example.invalid",
            "commit", "-q", "-m", f"fix {finding['finding_id']}",
        ],
        check=True,
        capture_output=True,
    )
    return {"status": "VERIFIED", "changed_files": [finding["file_path"]], "repair_attempts": 0}


def _run(
    tmp_path: Path,
    db_path: Path,
    token: str,
    *,
    remediation: Callable[..., Any] = _committing_fix,
) -> dict[str, Any]:
    return execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=remediation,
        integration_test_fn=lambda worktree: (True, "Integration suite green"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        reports_root=tmp_path / "reports",
        min_free_mb=1,
    )


def _fake_queue_delivery(calls: list[dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """The delivery seam: records the call and reports a queued delivery. Nothing is pushed, ``gh`` never runs."""

    def queue_delivery(db_path: Path, app_home: Path, **kwargs: Any) -> dict[str, Any]:
        calls.append({"db_path": db_path, "app_home": app_home, **kwargs})
        return {"status": "QUEUED", "mode": kwargs.get("mode"), "branch": (kwargs.get("review") or {}).get("branch")}

    return queue_delivery


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    with connect(db_path) as conn:
        return conn.execute(sql, args).fetchone()


def _branch_file(repo: Path, branch: str, rel_path: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{rel_path}"], check=True, capture_output=True, text=True
    ).stdout


def _branches(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "branch", "--list", "audit-fix/*"], capture_output=True, text=True
    ).stdout.strip()


def _history_reason(db_path: Path, finding_id: str) -> str:
    row = _one(
        db_path,
        "SELECT reason FROM finding_history WHERE finding_id=? AND to_lifecycle='RESOLVED' "
        "ORDER BY rowid DESC",
        finding_id,
    )
    return str(row["reason"]) if row else ""


# --- the headless path delivers ------------------------------------------------------------------------


def test_a_headless_execution_delivers_the_review_branch_and_queues_the_pull_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, repo, base_commit = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], delivery_mode="pull_request"
    )
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(auto_delivery, "queue_delivery", _fake_queue_delivery(calls))

    result = _run(tmp_path, db_path, token)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    review = result["review"]
    assert review["branch"].startswith("audit-fix/run-exec-1-")
    assert review["commit"] and review["commit"] != base_commit
    assert review["files_changed"] == ["calculator.py"]
    # The branch is real and holds the fix; the isolated worktree is gone.
    assert "divisor cannot be zero" in _branch_file(repo, review["branch"], "calculator.py")
    assert not Path(result["worktree_path"]).exists()
    # The execution records the branch, and the finding's history says where the fix is.
    row = _one(
        db_path,
        "SELECT status, review_branch, review_commit FROM execution_runs WHERE exec_id=?",
        result["exec_id"],
    )
    assert row["status"] == "COMPLETED"
    assert row["review_branch"] == review["branch"] and row["review_commit"] == review["commit"]
    assert _history_reason(db_path, "F-CALC-1") == f"FIX_ON_REVIEW_BRANCH {review['branch']} ({result['exec_id']})"
    # The control plane ran the project's own tests on the branch and queued the delivery in the project's mode.
    assert review["tests"]["status"] == "NOT_CONFIGURED"
    assert len(calls) == 1
    assert calls[0]["mode"] == "pull_request"
    assert calls[0]["exec_id"] == result["exec_id"] and calls[0]["final_status"] == "COMPLETED"
    assert calls[0]["review"]["branch"] == review["branch"]
    assert review["delivery"]["status"] == "QUEUED"
    # The agent's own push/merge commands are withdrawn: the control plane delivers.
    assert not any(cmd.startswith(("git push", "git merge")) for cmd in review["review_commands"])


def test_a_local_project_gets_the_branch_and_no_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(auto_delivery, "queue_delivery", _fake_queue_delivery(calls))

    result = _run(tmp_path, db_path, token)

    assert result["status"] == "COMPLETED"
    assert result["review"]["branch"].startswith("audit-fix/")
    assert "divisor cannot be zero" in _branch_file(repo, result["review"]["branch"], "calculator.py")
    assert "delivery" not in result["review"]
    assert calls == []
    assert not Path(result["worktree_path"]).exists()


def test_an_undecided_finding_keeps_the_run_partial_after_a_headless_finalization(tmp_path: Path) -> None:
    findings = [
        _finding("F-CALC-1", "calculator.py"),
        _finding(
            "F-FMT-2",
            "formatter.py",
            symbol="greet",
            line_start=1,
            line_end=2,
            evidence="return f'Hello, {name}'",
            recommendation="Strip name before formatting",
        ),
    ]
    db_path, token, _repo, _base = _prepare(tmp_path, findings, applied=["F-CALC-1"])

    result = _run(tmp_path, db_path, token)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    # F-FMT-2 was never decided: the run stays reviewable instead of closing as COMPLETED.
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='RUN-EXEC-1'")["status"] == "PARTIAL"
    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-FMT-2'")["lifecycle"] == "OPEN"


def test_no_verified_finding_creates_no_branch(tmp_path: Path) -> None:
    db_path, token, repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])

    def give_up(worktree: Path, finding: dict[str, Any], attempt: int) -> dict[str, Any]:
        return {"status": "ROLLED_BACK", "error": "the writer gave up", "repair_attempts": 1}

    result = _run(tmp_path, db_path, token, remediation=give_up)

    assert result["status"] == "ROLLED_BACK"
    assert result["review"] is None
    assert _one(db_path, "SELECT review_branch FROM execution_runs")["review_branch"] is None
    assert _branches(repo) == ""
    assert Path(result["worktree_path"]).is_dir()  # nothing was delivered, so the worktree is kept


# --- --deliver-exec: recovery of an execution finalized without delivery --------------------------------


def _legacy_finalized(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    delivery_mode: str = "local",
) -> tuple[Path, dict[str, Any], Path, str]:
    """An execution finalized the way the version before this fix did: DB updates only, worktree kept, no branch."""
    db_path, token, repo, base_commit = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], delivery_mode=delivery_mode
    )
    with monkeypatch.context() as patch:
        patch.setattr(executor, "_deliver_review_branch_in_transaction", lambda *args, **kwargs: None)
        patch.setattr(executor, "_finish_review_delivery", lambda *args, **kwargs: None)
        result = _run(tmp_path, db_path, token)
    assert result["review"] is None
    assert _one(db_path, "SELECT review_branch FROM execution_runs")["review_branch"] is None
    assert Path(result["worktree_path"]).is_dir()
    return db_path, result, repo, base_commit


def test_deliver_exec_delivers_a_finalized_execution_and_queues_the_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, result, repo, base_commit = _legacy_finalized(tmp_path, monkeypatch, delivery_mode="pull_request")
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(auto_delivery, "queue_delivery", _fake_queue_delivery(calls))

    out = deliver_finalized_execution(
        db_path, project_key="calc", exec_id=result["exec_id"], reports_root=tmp_path / "reports"
    )

    assert out["status"] == "COMPLETED"
    assert out["verified_finding_ids"] == ["F-CALC-1"]
    review = out["review"]
    assert review["branch"].startswith("audit-fix/run-exec-1-")
    assert review["commit"] != base_commit
    assert "divisor cannot be zero" in _branch_file(repo, review["branch"], "calculator.py")
    row = _one(
        db_path,
        "SELECT review_branch, review_commit FROM execution_runs WHERE exec_id=?",
        result["exec_id"],
    )
    assert row["review_branch"] == review["branch"] and row["review_commit"] == review["commit"]
    assert _history_reason(db_path, "F-CALC-1") == f"FIX_ON_REVIEW_BRANCH {review['branch']} ({result['exec_id']})"
    assert not Path(result["worktree_path"]).exists()
    assert len(calls) == 1 and calls[0]["mode"] == "pull_request"
    assert review["delivery"]["status"] == "QUEUED"
    # No new approval was needed and the repair loop never ran again.
    assert _one(db_path, "SELECT COUNT(*) AS n FROM execution_approvals")["n"] == 1


def test_deliver_exec_refuses_an_execution_of_another_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, result, repo, _base = _legacy_finalized(tmp_path, monkeypatch)

    with pytest.raises(RuntimeError, match="not found for project"):
        deliver_finalized_execution(db_path, project_key="other", exec_id=result["exec_id"])

    assert _branches(repo) == ""


def _break_status(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE execution_runs SET status='RUNNING' WHERE exec_id=?", (result["exec_id"],))
        conn.commit()


def _break_review_branch(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE execution_runs SET review_branch='audit-fix/already-delivered' WHERE exec_id=?",
            (result["exec_id"],),
        )
        conn.commit()


def _break_worktree_missing(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    shutil.rmtree(result["worktree_path"])


def _break_worktree_dirty(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    (Path(result["worktree_path"]) / "calculator.py").write_text("# uncommitted work\n", encoding="utf-8")


def _break_no_commit(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    subprocess.run(
        ["git", "-C", result["worktree_path"], "reset", "--hard", base_commit], check=True, capture_output=True
    )


def _break_repo_head(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    (repo / "formatter.py").write_text("# the repository moved on\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-qam", "later work"], check=True, capture_output=True)


def _break_finding_open(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE findings SET lifecycle='OPEN' WHERE finding_id='F-CALC-1'")
        conn.commit()


def _break_history(db_path: Path, result: dict[str, Any], repo: Path, base_commit: str) -> None:
    with connect(db_path) as conn:
        conn.execute("DELETE FROM finding_history WHERE finding_id='F-CALC-1'")
        conn.commit()


REFUSALS: list[tuple[str, Callable[..., None], str]] = [
    ("status", _break_status, "not COMPLETED or PARTIAL"),
    ("review-branch", _break_review_branch, "already has the review branch"),
    ("worktree-missing", _break_worktree_missing, "no longer exists"),
    ("worktree-dirty", _break_worktree_dirty, "is not clean"),
    ("no-commit", _break_no_commit, "no commit on top of"),
    ("repo-head", _break_repo_head, "not the execution's base commit"),
    ("finding-open", _break_finding_open, "not RESOLVED"),
    ("history", _break_history, "no finding_history row"),
]


@pytest.mark.parametrize("mutate, message", [(m, msg) for _name, m, msg in REFUSALS],
                         ids=[name for name, _m, _msg in REFUSALS])
def test_deliver_exec_refuses_and_changes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutate: Callable[..., None],
    message: str,
) -> None:
    db_path, result, repo, base_commit = _legacy_finalized(tmp_path, monkeypatch)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(auto_delivery, "queue_delivery", _fake_queue_delivery(calls))
    mutate(db_path, result, repo, base_commit)
    recorded_before = _one(
        db_path, "SELECT review_branch FROM execution_runs WHERE exec_id=?", result["exec_id"]
    )["review_branch"]

    with pytest.raises(RuntimeError, match=message):
        deliver_finalized_execution(
            db_path, project_key="calc", exec_id=result["exec_id"], reports_root=tmp_path / "reports"
        )

    # Nothing changed: no branch, no recorded delivery, no queued delivery.
    assert _branches(repo) == ""
    assert _one(db_path, "SELECT review_branch FROM execution_runs WHERE exec_id=?", result["exec_id"])[
        "review_branch"
    ] == recorded_before
    assert calls == []


def test_a_failure_after_the_branch_was_created_undoes_the_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An auto-approval limit (or a database error) after the branch exists must not leak it: a retry starts clean."""
    db_path, token, repo, _base_commit = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], delivery_mode="pull_request"
    )
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(auto_delivery, "queue_delivery", _fake_queue_delivery(calls))

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise PermissionError("auto-approval limit")

    monkeypatch.setattr(executor, "_check_auto_approval_limits", refuse)

    with pytest.raises(PermissionError, match="auto-approval limit"):
        _run(tmp_path, db_path, token)

    assert _branches(repo) == ""
    row = _one(db_path, "SELECT review_branch FROM execution_runs WHERE project_key='calc'")
    assert row is not None and row["review_branch"] is None
    assert calls == []
