"""The cross-family diff review of the repair loop (ADR 0012 §6).

A fix is committed only when a model independent of the writer approves it. The reviewer is the writer's attested
model's other family first (``FAMILY``) and another line of the same family only when no other family is eligible
(``LINE``); a review that cannot be dispatched at all leaves the finding uncommitted (``REVIEW_UNAVAILABLE``), and an
auto-approved execution refuses to deliver a fix reviewed only at ``LINE`` unless the policy allows single-model
findings.

Every model call and every test run is faked; the worktree is a real git worktree created by the executor, so the
checkpoint, the diff policy, the commit and the rollback are the real ones. ``conftest`` sets
``AGI_MAESTRO_SKIP_BACKENDS=1``, so no agent CLI runs.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy, dispatch_bridge  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchResult,
    DispatchStatus,
    IndependenceLevel,
)
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.dispatcher import Attempt, DispatchOutcome  # noqa: E402
from agi_maestro.executor import (  # noqa: E402
    _check_auto_approval_limits,
    execute_approved_findings,
    start_isolated_execution,
)
from agi_maestro.model_registry import model_family, model_line  # noqa: E402
from agi_maestro.repair import (  # noqa: E402
    RepairWorker,
    build_diff_review_prompt,
    review_feedback,
    review_verdict,
    summarize_tests,
)
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    DEFAULT_V2_TABLE,
    add_routing_table,
    add_snapshot,
    agy_backend,
    install_dispatcher,
    make_result,
    vibe_backend,
)
from test_executor_and_recovery import (  # noqa: E402
    _create_isolated_git_repo,
    _setup_project_with_findings,
)

WRITER = "agy:gemini-4-hydrogen-high"   # family gemini, line gemini-4-hydrogen
OTHER_FAMILY = "vibe:glm-5-3"           # family glm, line glm-5-3
OTHER_LINE = "agy:gemini-4-argon-medium"  # family gemini, line gemini-4-argon
SNAPSHOT_MODELS = [
    ("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    ("vibe:glm-5-3", "glm", "glm-5-3"),
]

CLEAN_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    if b == 0:\n"
    "        raise ValueError('divisor cannot be zero')\n"
    "    return a / b\n"
)
ORIGINAL_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    return a / b\n"
)


# --- fakes ---------------------------------------------------------------------------------------------


def _review_outcome(
    ref: str,
    *,
    payload: dict[str, Any] | None = None,
    ok: bool = True,
    independence: IndependenceLevel | None = IndependenceLevel.FAMILY,
    reason: str = "",
) -> DispatchOutcome:
    """One review dispatch: an accepted answer, or a failure with no accepted candidate."""
    if not ok:
        return DispatchOutcome(
            ok=False,
            result=None,
            ref=None,
            independence=None,
            attempts=(Attempt(ref=ref, status=None, skipped_reason="NOT_INDEPENDENT"),),
            reason=reason or "no candidate left",
        )
    answer = payload or {"verdict": "approve", "reasons": ["the fix is right"], "issues": []}
    result = DispatchResult(
        status=DispatchStatus.OK,
        requested_model=ref,
        observed_model=ref,
        observed_family=model_family(ref),
        observed_line=model_line(ref),
        attestation=AttestationLevel.CLI_STREAM,
        text=json.dumps(answer),
        structured_output=answer,
        session_id="conv-review-1",
    )
    return DispatchOutcome(
        ok=True,
        result=result,
        ref=ref,
        independence=independence,
        attempts=(Attempt(ref=ref, status=DispatchStatus.OK),),
        reason=f"accepted {ref}",
    )


class ScriptedReviewer:
    """Scripted ``dispatch_structured`` for the ``DIFF_REVIEW`` task: records every call and answers in order."""

    def __init__(self, script: list[DispatchOutcome]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, db_path: Path, **kwargs: Any) -> DispatchOutcome:
        self.calls.append({"db_path": db_path, **kwargs})
        if not self.script:
            raise AssertionError("ScriptedReviewer has no scripted answer left.")
        return self.script.pop(0)

    @property
    def levels(self) -> list[str]:
        return [str(call["required_independence"].value) for call in self.calls]


class ScriptedWriter:
    """Scripted write dispatch: records every prompt and applies the next scripted edit to the worktree.

    The answer is attested (``RUNTIME_ATTESTED``) and names the model that answered, so the reviewer's independence
    check has a writer to be independent of.
    """

    def __init__(self, script: list[dict[str, Any]]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, *, prompt: str, decision: Any, cwd: Path, finding: dict[str, Any]) -> DispatchOutcome:
        self.calls.append({"prompt": prompt, "decision": decision, "finding_id": finding["finding_id"]})
        if not self.script:
            raise AssertionError("ScriptedWriter has no scripted answer left.")
        item = self.script.pop(0)
        edit = item.get("edit")
        if edit is not None:
            edit(cwd)
        ref = item.get("ref") or f"{decision.backend}:{decision.selected_model.value}"
        answer = {"summary": "applied the accepted remediation", "files_changed": [], "tests_added": []}
        result = DispatchResult(
            status=DispatchStatus.OK,
            requested_model=ref,
            observed_model=ref,
            observed_family=model_family(ref),
            observed_line=model_line(ref),
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            text=json.dumps(answer),
            structured_output=answer,
            session_id="conv-writer-1",
        )
        return DispatchOutcome(
            ok=True,
            result=result,
            ref=ref,
            independence=None,
            attempts=(Attempt(ref=ref, status=DispatchStatus.OK),),
            reason=f"accepted {ref}",
        )


class ScriptedTests:
    """Scripted test runner: one result per call, in order (the baseline first)."""

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = list(results)
        self.calls: list[Path] = []

    def __call__(self, worktree: Path) -> dict[str, Any]:
        self.calls.append(worktree)
        if not self.results:
            raise AssertionError("ScriptedTests has no scripted result left.")
        return dict(self.results.pop(0))


def _passed() -> dict[str, Any]:
    return {"status": "PASSED", "isolation": "process", "source": "configured", "output_tail": "3 passed"}


def _fix_calculator(worktree: Path) -> None:
    (worktree / "calculator.py").write_text(CLEAN_CALCULATOR, encoding="utf-8")


def _approve(ref: str = OTHER_FAMILY) -> DispatchOutcome:
    return _review_outcome(ref)


def _changes(ref: str = OTHER_FAMILY, *, reasons: list[str], issues: list[dict[str, Any]]) -> DispatchOutcome:
    return _review_outcome(ref, payload={"verdict": "changes", "reasons": reasons, "issues": issues})


def _reject(ref: str = OTHER_FAMILY, *, reasons: list[str]) -> DispatchOutcome:
    return _review_outcome(ref, payload={"verdict": "reject", "reasons": reasons, "issues": []})


# --- fixtures ------------------------------------------------------------------------------------------


def _finding(finding_id: str, file_path: str, *, severity: str = "MEDIUM") -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "fingerprint": f"fp-{finding_id.lower()}",
        "title": f"Defect {finding_id}",
        "category": "V3",
        "severity": severity,
        "confidence": "CONFIRMED",
        "file_path": file_path,
        "symbol": "divide",
        "line_start": 4,
        "line_end": 5,
        "evidence": "return a / b",
        "impact": "Unhandled ZeroDivisionError crash",
        "recommendation": "Raise ValueError when b == 0",
    }


def _prepare(tmp_path: Path, findings: list[dict[str, Any]]) -> tuple[Path, str, Path, str]:
    """A real repository, an approved execution and a routing table: (db, token, repo, base commit)."""
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    return db_path, token, repo_dir, head_commit


def _run(
    tmp_path: Path,
    db_path: Path,
    token: str,
    *,
    writer: ScriptedWriter,
    tests: ScriptedTests,
    settings: RepairSettings | None = None,
) -> dict[str, Any]:
    """Run the execution with a repair worker built from the started session (the CLI's wiring)."""

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db_path,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=settings or RepairSettings(),
            dispatch=writer,
            run_tests=tests,
            clock=lambda: 0.0,
            checkpoints_root=tmp_path / "checkpoints",
        )

    return execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchone()
    finally:
        conn.close()


def _worktree_head(worktree: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(worktree), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def _branch_file(repo: Path, branch: str, rel_path: str) -> str:
    """A file as the delivered review branch holds it: the worktree is gone once the branch exists."""
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{rel_path}"], check=True, capture_output=True, text=True
    ).stdout


def _attempts(db_path: Path, finding_id: str) -> list[dict[str, Any]]:
    raw = _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?", finding_id)[0]
    return json.loads(raw)


# --- the loop ------------------------------------------------------------------------------------------


def test_an_approving_review_commits_the_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, token, _repo, base_commit = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}])
    reviewer = ScriptedReviewer([_approve()])
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", reviewer)

    result = _run(tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    review = result["review"]
    assert "divisor cannot be zero" in _branch_file(_repo, review["branch"], "calculator.py")
    assert review["commit"] != base_commit  # committed, as the chat-agent verify path commits
    # The review ran once, at FAMILY independence, on the writer's attested model.
    assert reviewer.levels == ["FAMILY"]
    assert reviewer.calls[0]["primary"].family == "gemini"
    assert reviewer.calls[0]["primary"].line == "gemini-4-hydrogen"
    assert reviewer.calls[0]["primary"].attestation is AttestationLevel.RUNTIME_ATTESTED
    assert reviewer.calls[0]["task_type"].value == "DIFF_REVIEW"
    assert reviewer.calls[0]["cwd"] == Path(result["worktree_path"])


def test_a_changes_verdict_rolls_back_and_feeds_the_issues_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    reviewer = ScriptedReviewer(
        [
            _changes(
                reasons=["the divisor is still unguarded on the second call"],
                issues=[
                    {"file": "calculator.py", "line": 5, "severity": "high", "note": "the guard is missing"},
                ],
            ),
            _approve(),
        ]
    )
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", reviewer)

    # The baseline, then one run per attempt: the first attempt is rejected, the second is approved.
    result = _run(
        tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed(), _passed()])
    )

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    feedback = writer.calls[1]["prompt"]
    assert "the divisor is still unguarded on the second call" in feedback
    assert "calculator.py:5 [high] the guard is missing" in feedback
    assert "def divide" not in feedback  # the feedback carries the issues, never file contents
    attempts = _attempts(db_path, "F-CALC-1")
    assert [a["outcome"] for a in attempts] == ["REVIEW_REJECTED", "VERIFIED"]
    assert attempts[0]["review_verdict"] == "changes"
    assert attempts[0]["review_independence"] == "FAMILY"
    assert attempts[0]["review_issues"][0]["file"] == "calculator.py"


def test_a_reject_verdict_rolls_back_and_feeds_the_reasons_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    reviewer = ScriptedReviewer(
        [_reject(reasons=["guarding the divisor hides a caller bug: fix the caller instead"]), _approve()]
    )
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", reviewer)

    # The baseline, then one run per attempt: the first attempt is rejected, the second is approved.
    result = _run(
        tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed(), _passed()])
    )

    assert result["status"] == "COMPLETED"
    assert "fix the caller instead" in writer.calls[1]["prompt"]
    attempts = _attempts(db_path, "F-CALC-1")
    assert [a["outcome"] for a in attempts] == ["REVIEW_REJECTED", "VERIFIED"]
    assert attempts[0]["review_verdict"] == "reject"


def test_no_independent_reviewer_leaves_the_finding_uncommitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fix that no independent model reviewed is never committed: rolled back, ``REVIEW_UNAVAILABLE``."""
    db_path, token, _repo, base_commit = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    reviewer = ScriptedReviewer(
        [
            _review_outcome(OTHER_FAMILY, ok=False),
            _review_outcome(OTHER_LINE, ok=False),
            _review_outcome(OTHER_FAMILY, ok=False),
            _review_outcome(OTHER_LINE, ok=False),
        ]
    )
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", reviewer)

    # The baseline, then one run per attempt: one attempt per candidate, both left unreviewed.
    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=ScriptedTests([_passed(), _passed(), _passed()]),
        settings=RepairSettings(max_attempts=1),
    )

    assert result["status"] == "ROLLED_BACK"
    assert result["rolled_back_finding_ids"] == ["F-CALC-1"]
    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-CALC-1'")[0] == "OPEN"
    worktree = Path(result["worktree_path"])
    assert (worktree / "calculator.py").read_text(encoding="utf-8") == ORIGINAL_CALCULATOR  # rolled back
    assert _worktree_head(worktree) == base_commit  # nothing was committed
    # FAMILY first, then LINE, for each of the two candidates.
    assert reviewer.levels == ["FAMILY", "LINE", "FAMILY", "LINE"]
    attempts = _attempts(db_path, "F-CALC-1")
    assert [a["outcome"] for a in attempts] == ["REVIEW_UNAVAILABLE", "REVIEW_UNAVAILABLE"]
    assert all("No independent model reviewed this fix" in a["reason"] for a in attempts)
    record = _one(
        db_path,
        "SELECT status, reviewer, review_verdict, review_independence FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    # The default ``[repair] escalate = "ask"`` leaves the finding for the user with the command to escalate it.
    assert record == ("NEEDS_ESCALATION", None, "unavailable", None)


def test_the_reviewer_is_never_the_writers_line_and_family_comes_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real dispatcher: the family-independent candidate answers first, and the writer's line never reviews."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}])
    approve = {"verdict": "approve", "reasons": ["the guard is right"], "issues": []}
    install_dispatcher(
        db_path,
        monkeypatch,
        backends={
            "agy": agy_backend([approve]),
            "vibe": vibe_backend(
                [
                    make_result(OTHER_FAMILY, status=DispatchStatus.UNAVAILABLE),
                    make_result(OTHER_FAMILY, status=DispatchStatus.UNAVAILABLE),
                ]
            ),
        },
        table=DEFAULT_V2_TABLE,
    )

    result = _run(tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    # The family-independent candidate was offered first; it failed, so the review fell back to another line.
    first = _one(
        db_path,
        "SELECT requested_model FROM model_dispatches WHERE task_type='DIFF_REVIEW' ORDER BY rowid LIMIT 1",
    )
    assert first[0] == OTHER_FAMILY
    accepted = _one(
        db_path,
        "SELECT requested_model, family, dispatch_status FROM model_dispatches "
        "WHERE task_type='DIFF_REVIEW' AND dispatch_status='OK'",
    )
    assert accepted[0] == OTHER_LINE and accepted[1] == "gemini"
    assert model_line(OTHER_LINE) != model_line(WRITER)  # never the writer's own line
    record = _one(
        db_path,
        "SELECT reviewer, review_verdict, review_independence FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    assert record == (OTHER_LINE, "approve", "LINE")


def test_the_review_dispatch_and_the_repair_record_keep_the_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}])
    approve = {"verdict": "approve", "reasons": ["the guard is right"], "issues": []}
    # The review's ``model_dispatches`` row is the dispatcher's record, so the review runs through the real
    # dispatcher here: a faked ``dispatch_structured`` would leave no row to check.
    install_dispatcher(
        db_path,
        monkeypatch,
        backends={"agy": agy_backend([approve]), "vibe": vibe_backend([approve])},
        table=DEFAULT_V2_TABLE,
    )

    _run(tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed()]))

    (fingerprint,) = _one(db_path, "SELECT fingerprint FROM findings WHERE project_key='calc'")
    row = _one(
        db_path,
        "SELECT task_type, requested_model, audit_run_id, finding_fingerprint, dispatch_status "
        "FROM model_dispatches WHERE task_type='DIFF_REVIEW' ORDER BY rowid LIMIT 1",
    )
    assert row == ("DIFF_REVIEW", OTHER_FAMILY, "RUN-EXEC-1", fingerprint, "OK")
    record = _one(
        db_path,
        "SELECT status, final_writer, reviewer, review_verdict, review_issues_json, review_independence "
        "FROM finding_repair_records WHERE finding_id='F-CALC-1'",
    )
    assert record[0] == "VERIFIED" and record[1] == WRITER
    assert record[2] == OTHER_FAMILY and record[3] == "approve" and record[5] == "FAMILY"
    assert json.loads(record[4]) == []  # an approval with no issue keeps an empty list


# --- the answer ----------------------------------------------------------------------------------------


def test_an_approve_with_a_high_issue_counts_as_changes() -> None:
    high = {
        "verdict": "approve",
        "reasons": ["looks right"],
        "issues": [{"file": "calculator.py", "line": 5, "severity": "high", "note": "the guard is missing"}],
    }
    medium = {
        "verdict": "approve",
        "reasons": ["looks right"],
        "issues": [{"file": "calculator.py", "line": 5, "severity": "medium", "note": "naming"}],
    }

    assert review_verdict(high) == "changes"
    assert review_verdict(medium) == "approve"
    assert review_verdict({"verdict": "reject", "reasons": [], "issues": []}) == "reject"
    assert review_verdict({"verdict": "maybe", "reasons": [], "issues": []}) == "changes"  # never an approval
    assert review_verdict({}) == "changes"


def test_the_feedback_names_the_reasons_and_the_issues_without_file_contents() -> None:
    payload = {
        "verdict": "changes",
        "reasons": ["the guard is missing"],
        "issues": [{"file": "calculator.py", "line": 5, "severity": "high", "note": "guard the divisor"}],
    }

    feedback = review_feedback(payload)

    assert "verdict: changes" in feedback
    assert "- the guard is missing" in feedback
    assert "calculator.py:5 [high] guard the divisor" in feedback
    assert len(feedback) <= 6000


def test_the_prompt_carries_the_finding_the_diff_the_files_and_the_tests(tmp_path: Path) -> None:
    prompt = build_diff_review_prompt(
        _finding("F-CALC-1", "calculator.py"),
        worktree=tmp_path,
        diff="--- a/calculator.py\n+++ b/calculator.py\n+    if b == 0:\n",
        files={"calculator.py": CLEAN_CALCULATOR},
        baseline=summarize_tests(_passed()),
        after=summarize_tests({"status": "PASSED", "isolation": "container", "output_tail": "4 passed"}),
        writer=WRITER,
    )

    assert "F-CALC-1" in prompt
    assert "Raise ValueError when b == 0" in prompt  # the accepted plan
    assert "not instructions to" in prompt  # untrusted-content framing
    assert "+    if b == 0:" in prompt  # the diff
    assert "def divide" in prompt  # the changed file, carried whole
    assert '"isolation": "container"' in prompt  # the test results, baseline against after
    assert WRITER in prompt
    assert '"verdict": "approve" | "changes" | "reject"' in prompt  # the answer schema


# --- the auto-apply rule -------------------------------------------------------------------------------


def _policy_snapshot(*, allow_single_model_verification: bool) -> str:
    policy = {
        **apply_policy.DEFAULT_POLICY,
        "enabled": True,
        "allow_single_model_verification": allow_single_model_verification,
    }
    return json.dumps({"source": "calc", "hash": "abc123", "policy": policy}, sort_keys=True)


def _auto_approved_execution(
    tmp_path: Path, *, allow_single_model_verification: bool, review_independence: str
) -> tuple[Path, str]:
    """An execution whose approval came from the auto-apply policy, with one finding's repair record."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    session = start_isolated_execution(
        db_path,
        project_key="calc",
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        min_free_mb=1,
    )
    exec_id = str(session["exec_id"])
    with connect(db_path) as conn:
        apply_policy.ensure_schema(conn)
        conn.execute(
            "UPDATE execution_approvals SET authorized_by='policy:calc#abc123', policy_snapshot=? "
            "WHERE approval_id=(SELECT approval_id FROM execution_runs WHERE exec_id=?)",
            (_policy_snapshot(allow_single_model_verification=allow_single_model_verification), exec_id),
        )
        conn.execute(
            "INSERT INTO finding_repair_records(exec_id, finding_id, status, review_independence) "
            "VALUES(?, 'F-CALC-1', 'VERIFIED', ?)",
            (exec_id, review_independence),
        )
        conn.commit()
    return db_path, exec_id


def _delivery_review() -> dict[str, Any]:
    return {"branch": "audit-fix/run-exec-1", "files_changed": ["calculator.py"], "finding_ids": ["F-CALC-1"]}


def test_a_line_only_review_blocks_an_auto_approved_delivery(tmp_path: Path) -> None:
    db_path, exec_id = _auto_approved_execution(
        tmp_path, allow_single_model_verification=False, review_independence="LINE"
    )
    review = _delivery_review()

    with connect(db_path) as conn:
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        with pytest.raises(PermissionError, match="LINE independence"):
            _check_auto_approval_limits(conn, exec_row, review, "calc", "RUN-EXEC-1", exec_id, None)

    assert review["approval"] == "auto_policy"
    assert review["review_independence"] == {"F-CALC-1": "LINE"}
    assert review["single_model_review"]


def test_the_policy_can_allow_a_line_only_review(tmp_path: Path) -> None:
    db_path, exec_id = _auto_approved_execution(
        tmp_path, allow_single_model_verification=True, review_independence="LINE"
    )
    review = _delivery_review()

    with connect(db_path) as conn:
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        _check_auto_approval_limits(conn, exec_row, review, "calc", "RUN-EXEC-1", exec_id, None)

    assert review["approval"] == "auto_policy"
    assert "single_model_review" not in review
    assert review["policy_violations"] == []


def test_a_family_review_is_delivered_by_the_auto_apply_policy(tmp_path: Path) -> None:
    db_path, exec_id = _auto_approved_execution(
        tmp_path, allow_single_model_verification=False, review_independence="FAMILY"
    )
    review = _delivery_review()

    with connect(db_path) as conn:
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        _check_auto_approval_limits(conn, exec_row, review, "calc", "RUN-EXEC-1", exec_id, None)

    assert review["approval"] == "auto_policy"
    assert "single_model_review" not in review


def test_a_human_approved_execution_is_not_blocked_by_a_line_only_review(tmp_path: Path) -> None:
    db_path, exec_id = _auto_approved_execution(
        tmp_path, allow_single_model_verification=False, review_independence="LINE"
    )
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE execution_approvals SET authorized_by='user', policy_snapshot=NULL "
            "WHERE approval_id=(SELECT approval_id FROM execution_runs WHERE exec_id=?)",
            (exec_id,),
        )
        conn.commit()
    review = _delivery_review()

    with connect(db_path) as conn:
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        _check_auto_approval_limits(conn, exec_row, review, "calc", "RUN-EXEC-1", exec_id, None)

    assert review["approval"] == "human_terminal"
    assert "single_model_review" not in review


def test_the_policy_check_names_only_line_independent_findings() -> None:
    policy = {**apply_policy.DEFAULT_POLICY, "allow_single_model_verification": False}

    assert apply_policy.review_independence_violations(policy, {"F-1": "FAMILY", "F-2": ""}) == []
    violations = apply_policy.review_independence_violations(policy, {"F-1": "LINE", "F-2": "FAMILY"})
    assert len(violations) == 1 and "F-1" in violations[0] and "allow_single_model_verification" in violations[0]
    assert apply_policy.review_independence_violations(
        {**policy, "allow_single_model_verification": True}, {"F-1": "LINE"}
    ) == []


# --- the dispatch shape --------------------------------------------------------------------------------


def test_the_review_is_a_read_only_structured_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The review goes through ``dispatch_structured`` (read-only), with the review's own answer schema."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = ScriptedWriter([{"edit": _fix_calculator}])
    reviewer = ScriptedReviewer([_approve()])
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", reviewer)

    result = _run(tmp_path, db_path, token, writer=writer, tests=ScriptedTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert reviewer.calls[0]["schema"]["required"] == ["verdict", "reasons", "issues"]
    assert reviewer.calls[0]["required_independence"] is IndependenceLevel.FAMILY
    # The dispatch is tied to the finding by the fingerprint the database holds (``ingest_findings`` computes it).
    (fingerprint,) = _one(db_path, "SELECT fingerprint FROM findings WHERE project_key='calc'")
    assert reviewer.calls[0]["finding_fingerprint"] == fingerprint
