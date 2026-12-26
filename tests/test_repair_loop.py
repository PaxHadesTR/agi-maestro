"""The repair loop: an approved execution is fixed with no chat agent (ADR 0012 §1, §4, §9).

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

from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchResult,
    DispatchStatus,
    IndependenceLevel,
)
from agi_maestro.db import authorize_execution, connect  # noqa: E402
from agi_maestro.dispatcher import Attempt, DispatchOutcome  # noqa: E402
from agi_maestro import repair  # noqa: E402
from agi_maestro.executor import execute_approved_findings  # noqa: E402
from agi_maestro.model_policy import TaskType  # noqa: E402
from agi_maestro.project_settings import get_settings, set_settings  # noqa: E402
from agi_maestro.repair import (  # noqa: E402
    RepairWorker,
    build_repair_prompt,
    failed_tests,
    regressions,
    summarize_tests,
    inconclusive_outcome,
)
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402
from test_executor_and_recovery import (  # noqa: E402
    _create_isolated_git_repo,
    _setup_project_with_findings,
)

STANDARD_WRITER = "agy:gemini-4-hydrogen-high"  # the STANDARD tier's first candidate
STANDARD_FALLBACK = "vibe:glm-5-3"              # the STANDARD tier's second candidate
ESCALATION_MODEL = ("claude:opus", "claude", "opus")  # the advisor's model: family claude, line opus
ESCALATION_WRITER = "claude:opus"
SECOND_ESCALATION_MODEL = ("claude:sonnet", "claude", "sonnet")  # the advisor's second model
SECOND_ESCALATION_WRITER = "claude:sonnet"
SNAPSHOT_MODELS = [
    ("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    ("vibe:glm-5-3", "glm", "glm-5-3"),
]
# A table whose STANDARD tier is the Vibe writer alone, so the default dispatch has exactly one write candidate.
VIBE_WRITER_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["vibe:glm-5-3"],
    "CRITICAL": ["agy:gemini-4-argon-medium"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}

CLEAN_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    if b == 0:\n"
    "        raise ValueError('divisor cannot be zero')\n"
    "    return a / b\n"
)
# The repository's own formatter.py, which is what the finding's checkpoint holds.
ORIGINAL_FORMATTER = "def greet(name: str) -> str:\n    return f'Hello, {name}'\n"
PRINT_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    print('dividing')\n"
    "    if b == 0:\n"
    "        raise ValueError('divisor cannot be zero')\n"
    "    return a / b\n"
)
CLEAN_FORMATTER = "def greet(name: str) -> str:\n    return f'Hello, {name.strip()}'\n"


# --- fakes ---------------------------------------------------------------------------------------------


def _outcome(
    ref: str,
    *,
    ok: bool = True,
    status: DispatchStatus = DispatchStatus.OK,
    payload: dict[str, Any] | None = None,
    attempts: tuple[Attempt, ...] | None = None,
    family: str = "gemini",
    line: str = "gemini-4-hydrogen",
    attestation: AttestationLevel = AttestationLevel.CLI_STREAM,
) -> DispatchOutcome:
    """One dispatcher outcome: an accepted answer, or a failure with no accepted candidate."""
    result = DispatchResult(
        status=status,
        requested_model=ref,
        observed_model=ref if ok else None,
        observed_family=family if ok else "unknown",
        observed_line=line if ok else "",
        attestation=attestation,
        text=json.dumps(payload or {}),
        structured_output=payload if ok else None,
        session_id="conv-repair-1" if ok else None,
        error_message="" if ok else "the writer failed",
    )
    return DispatchOutcome(
        ok=ok,
        result=result,
        ref=ref if ok else None,
        independence=None,
        attempts=attempts if attempts is not None else (Attempt(ref=ref, status=status),),
        reason=f"accepted {ref}" if ok else f"stopped on {status.value} from {ref}",
    )


class FakeWriter:
    """Scripted write dispatch: records every prompt and applies the next scripted edit to the worktree.

    Each scripted item is a mapping: ``edit`` (a callable taking the worktree), ``ref`` (the model that answers;
    the pinned candidate by default), ``family``/``line`` (the writer's attested model), ``ok``, ``status`` and
    ``attempts`` (the dispatcher's attempt list, for a candidate that was skipped before dispatch). The answer payload
    is always a valid repair summary. ``escalation`` is recorded when the loop sends an escalation dispatch.
    """

    def __init__(self, script: list[dict[str, Any]]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        *,
        prompt: str,
        decision: Any,
        cwd: Path,
        finding: dict[str, Any],
        escalation: bool = False,
    ) -> DispatchOutcome:
        call: dict[str, Any] = {"prompt": prompt, "decision": decision, "finding_id": finding["finding_id"]}
        if escalation:
            call["escalation"] = True
        self.calls.append(call)
        if not self.script:
            raise AssertionError("FakeWriter has no scripted answer left.")
        item = self.script.pop(0)
        edit = item.get("edit")
        if edit is not None:
            edit(cwd)
        ref = item.get("ref") or f"{decision.backend}:{decision.selected_model.value}"
        return _outcome(
            ref,
            ok=bool(item.get("ok", True)),
            status=item.get("status", DispatchStatus.OK),
            payload={"summary": "applied the accepted remediation", "files_changed": [], "tests_added": []},
            attempts=item.get("attempts"),
            family=str(item.get("family") or "gemini"),
            line=str(item.get("line") or "gemini-4-hydrogen"),
        )


class FakeTests:
    """Scripted test runner: one result per call, in order (the baseline first)."""

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = list(results)
        self.calls: list[Path] = []

    def __call__(self, worktree: Path) -> dict[str, Any]:
        self.calls.append(worktree)
        if not self.results:
            raise AssertionError("FakeTests has no scripted result left.")
        return dict(self.results.pop(0))


def _passed() -> dict[str, Any]:
    return {"status": "PASSED", "isolation": "process", "source": "configured", "output_tail": "3 passed"}


def _failed(*names: str) -> dict[str, Any]:
    tail = "\n".join(f"FAILED {name} - AssertionError: boom" for name in names)
    return {"status": "FAILED", "isolation": "process", "source": "configured", "output_tail": tail}


def _fix_calculator(worktree: Path) -> None:
    (worktree / "calculator.py").write_text(CLEAN_CALCULATOR, encoding="utf-8")


def _fix_calculator_with_print(worktree: Path) -> None:
    (worktree / "calculator.py").write_text(PRINT_CALCULATOR, encoding="utf-8")


def _fix_formatter(worktree: Path) -> None:
    (worktree / "formatter.py").write_text(CLEAN_FORMATTER, encoding="utf-8")


# --- fixtures ------------------------------------------------------------------------------------------


def _finding(
    finding_id: str,
    file_path: str,
    *,
    severity: str = "MEDIUM",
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
        "severity": severity,
        "confidence": "CONFIRMED",
        "file_path": file_path,
        "symbol": symbol,
        "line_start": line_start,
        "line_end": line_end,
        "evidence": evidence,
        "impact": "Unhandled ZeroDivisionError crash",
        "recommendation": recommendation,
    }


def _approving_review(**_: Any) -> dict[str, Any]:
    """The review hook these tests use: the cross-family review has its own tests (``test_diff_review``)."""
    return {"approved": True, "verdict": "approve", "reasons": [], "issues": []}


def _prepare(
    tmp_path: Path,
    findings: list[dict[str, Any]],
    *,
    escalation: bool = False,
    escalation_models: list[tuple[str, str, str]] | None = None,
) -> tuple[Path, str, Path, str]:
    """A real repository, an approved execution and a routing table: (db, token, repo, base commit).

    ``escalation`` adds the advisor's model to the snapshot as an ``ESCALATION`` row (ADR 0012 §7);
    ``escalation_models`` replaces that one model with the given list.
    """
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    models = escalation_models if escalation_models is not None else ([ESCALATION_MODEL] if escalation else None)
    add_snapshot(db_path, SNAPSHOT_MODELS, escalation=models)
    return db_path, token, repo_dir, head_commit


def _run(
    tmp_path: Path,
    db_path: Path,
    token: str,
    *,
    writer: FakeWriter,
    tests: FakeTests,
    settings: RepairSettings | None = None,
    review_fn: Any = _approving_review,
    escalation: bool = False,
) -> dict[str, Any]:
    """Run the execution with a repair worker built from the started session (the CLI's wiring).

    ``review_fn=None`` keeps the built-in cross-family reviewer (``test_diff_review`` covers it); ``escalation`` is
    what ``execute-approved --escalate`` passes (ADR 0012 §7).
    """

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
            review_fn=review_fn,
            escalation=escalation,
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
        escalation=escalation,
    )


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchone()
    finally:
        conn.close()


def _branch_file(repo: Path, branch: str, rel_path: str) -> str:
    """A file as the delivered review branch holds it: the worktree is gone once the branch exists."""
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{rel_path}"], check=True, capture_output=True, text=True
    ).stdout


# --- the loop ------------------------------------------------------------------------------------------


def test_a_clean_first_attempt_commits_the_finding_and_records_it(tmp_path: Path) -> None:
    db_path, token, _repo, base_commit = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed()])  # baseline, then the attempt

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    # The fix is delivered on the local review branch and the isolated worktree is gone (ADR 0012 §8).
    review = result["review"]
    assert review["branch"].startswith("audit-fix/")
    assert not Path(result["worktree_path"]).exists()
    assert "divisor cannot be zero" in _branch_file(_repo, review["branch"], "calculator.py")
    # The finding is committed, as the chat-agent verify path commits it: the review branch can be read per finding.
    assert review["commit"] != base_commit
    assert _one(db_path, "SELECT commit_sha FROM finding_executions WHERE finding_id='F-CALC-1'")[0]
    # The baseline is taken once, on the untouched worktree, and kept on the execution.
    assert len(tests.calls) == 2
    baseline = json.loads(_one(db_path, "SELECT baseline_tests_json FROM execution_runs")[0])
    assert baseline["status"] == "PASSED"
    # One record per finding: the attempt, its model, its outcome, the final writer and the isolation.
    record = _one(
        db_path,
        "SELECT status, attempts_json, final_writer, test_isolation FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    assert record[0] == "VERIFIED" and record[2] == STANDARD_WRITER and record[3] == "process"
    attempts = json.loads(record[1])
    assert [a["outcome"] for a in attempts] == ["VERIFIED"] and attempts[0]["model"] == STANDARD_WRITER


def test_the_prompt_carries_the_finding_the_allowed_files_and_the_manifest(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}])

    _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    prompt = writer.calls[0]["prompt"]
    assert "F-CALC-1" in prompt
    assert "FILES YOU MAY CHANGE:" in prompt and "- calculator.py" in prompt
    assert "WORKTREE MANIFEST" in prompt
    assert "formatter.py" in prompt  # the manifest lists the worktree, not only the finding's file
    assert "Raise ValueError when b == 0" in prompt  # the accepted remediation
    assert "files_changed" in prompt  # the answer schema


def test_a_red_team_violation_is_rolled_back_and_fed_back_to_the_next_attempt(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator_with_print}, {"edit": _fix_calculator}])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    assert "raw print()" in writer.calls[1]["prompt"]  # the violation note is the second attempt's feedback
    assert "print(" not in _branch_file(_repo, result["review"]["branch"], "calculator.py")
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["VIOLATION", "VERIFIED"]
    assert "raw print()" in attempts[0]["reason"]


def test_a_regression_against_the_baseline_is_rolled_back_and_fed_back(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _failed("tests/test_calculator.py::test_divide"), _passed()])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    feedback = writer.calls[1]["prompt"]
    assert "tests/test_calculator.py::test_divide" in feedback
    assert "AssertionError: boom" in feedback  # the bounded output tail
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["REGRESSION", "VERIFIED"]


def test_a_test_run_that_no_longer_completes_is_a_regression(tmp_path: Path) -> None:
    """A baseline that failed and a run that times out: the fix broke the test run, so it is rolled back."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    tests = FakeTests(
        [
            _failed("tests/test_legacy.py::test_old"),
            {"status": "TIMEOUT", "isolation": "process", "source": "configured", "output_tail": ""},
            _passed(),
        ]
    )

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    assert "the tests no longer complete: TIMEOUT" in writer.calls[1]["prompt"]
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["REGRESSION", "VERIFIED"]


def test_a_test_that_already_failed_in_the_baseline_is_not_a_regression(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}])
    tests = FakeTests([_failed("tests/test_legacy.py::test_old"), _failed("tests/test_legacy.py::test_old")])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 1  # accepted on the first attempt: the failure was already there
    assert _one(db_path, "SELECT status FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0] == "VERIFIED"


def test_a_failed_baseline_without_test_names_marks_the_attempt_inconclusive(tmp_path: Path) -> None:
    """A runner that names no failure leaves nothing to compare: the attempt is accepted and its record says so."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}])
    tests = FakeTests([_failed(), _failed()])  # a baseline and an after that name no failing test

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 1  # accepted: the comparison cannot tell
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["VERIFIED"]
    assert attempts[0]["tests_inconclusive"] is True


def test_giving_up_leaves_the_finding_open_and_the_next_finding_still_runs(tmp_path: Path) -> None:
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
    db_path, token, _repo, _base = _prepare(tmp_path, findings)
    # Two candidates, two attempts each: four violations for the first finding, then a clean fix for the second.
    writer = FakeWriter(
        [{"edit": _fix_calculator_with_print} for _ in range(4)] + [{"edit": _fix_formatter}]
    )
    tests = FakeTests([_passed()] + [_passed() for _ in range(5)])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "PARTIAL"
    assert result["rolled_back_finding_ids"] == ["F-CALC-1"]
    assert result["verified_finding_ids"] == ["F-FMT-2"]
    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-CALC-1'")[0] == "OPEN"
    record = _one(
        db_path,
        "SELECT status, attempts_json, final_writer FROM finding_repair_records WHERE finding_id='F-CALC-1'",
    )
    # The default ``[repair] escalate = "ask"`` leaves the finding for the user with the command to escalate it.
    assert record[0] == "NEEDS_ESCALATION" and record[2] is None
    attempts = json.loads(record[1])
    assert len(attempts) == 4 and all(a["outcome"] == "VIOLATION" for a in attempts)
    assert all(a["reason"] for a in attempts)  # every attempt's reason is recorded
    branch = result["review"]["branch"]
    assert "print(" not in _branch_file(_repo, branch, "calculator.py")  # rolled back
    assert "name.strip()" in _branch_file(_repo, branch, "formatter.py")


def test_max_attempts_per_candidate_then_the_next_candidate(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator_with_print}, {"edit": _fix_calculator}])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),
        settings=RepairSettings(max_attempts=1),
    )

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    assert writer.calls[0]["decision"].selected_model.value == "gemini-4-hydrogen-high"
    assert writer.calls[1]["decision"].selected_model.value == "glm-5-3"  # the next candidate
    assert writer.calls[1]["decision"].alternatives == ()  # the candidates already tried are not offered again
    assert _one(db_path, "SELECT final_writer FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0] == (
        STANDARD_FALLBACK
    )


def test_a_dispatch_failure_is_fed_back_and_the_next_attempt_runs(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter(
        [
            {"ok": False, "status": DispatchStatus.TIMEOUT},
            {"edit": _fix_calculator},
        ]
    )

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert "TIMEOUT" in writer.calls[1]["prompt"]
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["DISPATCH_FAILED", "VERIFIED"]


def test_a_failed_dispatch_is_rolled_back_before_the_next_attempt(tmp_path: Path) -> None:
    """A write that fails after editing the worktree must not leave its edit in the next attempt's diff."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    seen: list[str] = []

    def record_then_fix(worktree: Path) -> None:
        seen.append((worktree / "formatter.py").read_text(encoding="utf-8"))
        _fix_calculator(worktree)

    writer = FakeWriter(
        [
            # The failed attempt edits a file the finding may not touch: left behind, it would be a scope violation.
            {"edit": _fix_formatter, "ok": False, "status": DispatchStatus.TIMEOUT},
            {"edit": record_then_fix},
        ]
    )

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    # The second attempt starts at the finding's checkpoint: the failed attempt's edit is not in its diff.
    assert seen == [ORIGINAL_FORMATTER]
    branch = result["review"]["branch"]
    assert "name.strip()" not in _branch_file(_repo, branch, "formatter.py")
    assert "divisor cannot be zero" in _branch_file(_repo, branch, "calculator.py")
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["DISPATCH_FAILED", "VERIFIED"]


def test_a_skipped_candidate_is_exhausted_and_the_attempt_belongs_to_the_model_that_ran(tmp_path: Path) -> None:
    """A pinned candidate skipped before dispatch (``NO_WRITE_MODE``) is not retried, and the attempt is its own."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter(
        [
            {
                "ref": STANDARD_FALLBACK,
                "ok": False,
                "status": DispatchStatus.TIMEOUT,
                "attempts": (
                    Attempt(ref=STANDARD_WRITER, status=None, skipped_reason="NO_WRITE_MODE"),
                    Attempt(ref=STANDARD_FALLBACK, status=DispatchStatus.TIMEOUT),
                ),
            },
            {"edit": _fix_calculator},
        ]
    )

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 2
    # The skipped candidate is exhausted, so the next attempt goes to the model that actually ran.
    assert writer.calls[1]["decision"].selected_model.value == "glm-5-3"
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0]
    )
    assert [a["outcome"] for a in attempts] == ["DISPATCH_FAILED", "VERIFIED"]
    assert attempts[0]["model"] == STANDARD_FALLBACK  # the model that ran, not the skipped pinned one
    assert _one(db_path, "SELECT final_writer FROM finding_repair_records WHERE finding_id='F-CALC-1'")[0] == (
        STANDARD_FALLBACK
    )


def test_a_second_call_for_the_same_finding_is_a_no_op(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator}])
    worker: RepairWorker | None = None

    def factory(session: dict[str, Any]) -> RepairWorker:
        nonlocal worker
        worker = RepairWorker(
            db_path,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            dispatch=writer,
            run_tests=FakeTests([_passed(), _passed()]),
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
        )
        return worker

    execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        min_free_mb=1,
    )

    assert worker is not None
    finding = {"finding_id": "F-CALC-1", "severity": "MEDIUM", "file_path": "calculator.py"}
    again = worker(worker.worktree, finding, 1)
    assert again["status"] == "VERIFIED"
    assert len(writer.calls) == 1  # the loop did not dispatch again


def test_the_default_dispatch_goes_through_dispatch_write_and_records_the_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without an injected dispatch the loop uses ``dispatch_write``: a ``model_dispatches`` row per attempt."""
    from agi_maestro.backends.base import WriteMode
    from dispatch_fakes import install_dispatcher, vibe_backend

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])

    def answer(request: Any) -> dict[str, Any]:
        (request.cwd / "calculator.py").write_text(CLEAN_CALCULATOR, encoding="utf-8")
        return {"summary": "guarded the divisor", "files_changed": ["calculator.py"], "tests_added": []}

    install_dispatcher(
        db_path,
        monkeypatch,
        backends={"vibe": vibe_backend([answer], write_mode=WriteMode.FILE_TOOLS)},
        table=VIBE_WRITER_TABLE,
    )

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db_path,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            run_tests=FakeTests([_passed(), _passed()]),
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
        )

    result = execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        min_free_mb=1,
    )

    assert result["status"] == "COMPLETED"
    row = _one(
        db_path,
        "SELECT task_type, requested_model, audit_run_id, finding_fingerprint, dispatch_status "
        "FROM model_dispatches WHERE requested_model='vibe:glm-5-3'",
    )
    # The dispatch is recorded against the finding's own stored fingerprint.
    (fingerprint,) = _one(db_path, "SELECT fingerprint FROM findings WHERE project_key='calc'")
    assert row == ("REPAIR", "vibe:glm-5-3", "RUN-EXEC-1", fingerprint, "OK")


@pytest.mark.parametrize("status", ["ROLLED_BACK", "FAILED"])
def test_a_callback_that_gives_up_records_the_attempts_it_used(tmp_path: Path, status: str) -> None:
    """A callback that ran its own loop reports its attempts, and the executor records them on the give-up path."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])

    def remediation_fn(worktree: Path, finding: dict[str, Any], attempt: int) -> dict[str, Any]:
        return {
            "status": status,
            "finding_id": finding["finding_id"],
            "error": "no attempt fixed it",
            "repair_attempts": 2,
        }

    result = execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=remediation_fn,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )

    assert result["status"] == "ROLLED_BACK"
    assert result["rolled_back_finding_ids"] == ["F-CALC-1"]
    assert _one(
        db_path, "SELECT status, repair_attempts FROM finding_executions WHERE finding_id='F-CALC-1'"
    ) == ("ROLLED_BACK", 2)
    assert result["findings"][0]["repair_attempts"] == 2


# --- the pieces ----------------------------------------------------------------------------------------

def test_regressions_compares_the_baseline_with_the_run() -> None:
    passed = summarize_tests({"status": "PASSED", "output_tail": "3 passed"})
    broken = summarize_tests({"status": "FAILED", "output_tail": "FAILED tests/test_a.py::test_x - boom"})
    already = summarize_tests({"status": "FAILED", "output_tail": "FAILED tests/test_a.py::test_x - boom"})
    other = summarize_tests({"status": "FAILED", "output_tail": "FAILED tests/test_b.py::test_y - boom"})

    assert regressions(passed, passed) == []
    assert regressions(passed, broken) == ["tests/test_a.py::test_x"]
    assert regressions(already, already) == []  # failing before the fix: not blamed on it
    assert regressions(already, other) == ["tests/test_b.py::test_y"]
    assert regressions(summarize_tests({"status": "NOT_CONFIGURED"}), broken) == []
    assert regressions(summarize_tests({"status": "TIMEOUT"}), broken) == []


def test_a_worse_test_outcome_than_the_baseline_is_a_regression() -> None:
    """PASSED < FAILED < ERROR/TIMEOUT: a run that no longer completes broke the test run."""
    passed = summarize_tests({"status": "PASSED", "output_tail": "3 passed"})
    failed = summarize_tests({"status": "FAILED", "output_tail": "FAILED tests/test_a.py::test_x - boom"})
    timed_out = summarize_tests({"status": "TIMEOUT", "output_tail": ""})
    errored = summarize_tests({"status": "ERROR", "output_tail": ""})

    assert regressions(failed, timed_out) == ["the tests no longer complete: TIMEOUT"]
    assert regressions(failed, errored) == ["the tests no longer complete: ERROR"]
    assert regressions(failed, passed) == []  # better than the baseline: not a regression
    assert regressions(timed_out, failed) == []  # a baseline that could not complete is not compared
    assert regressions(errored, timed_out) == []
    assert regressions(summarize_tests({"status": "NOT_CONFIGURED"}), timed_out) == []


def test_a_failed_baseline_without_test_names_is_inconclusive() -> None:
    """Nothing to compare test by test: no regression, but the attempt's record says the comparison could not tell."""
    named = summarize_tests({"status": "FAILED", "output_tail": "FAILED tests/test_a.py::test_x - boom"})
    unnamed = summarize_tests({"status": "FAILED", "output_tail": "1 failed"})
    passed = summarize_tests({"status": "PASSED", "output_tail": "3 passed"})

    assert regressions(unnamed, unnamed) == []
    assert inconclusive_outcome(unnamed, unnamed) is True
    assert inconclusive_outcome(named, named) is False  # the names are parseable: compared test by test
    assert inconclusive_outcome(unnamed, passed) is False
    assert inconclusive_outcome(passed, unnamed) is False


def test_failed_tests_reads_the_pytest_summary() -> None:
    output = (
        "tests/test_a.py::test_x PASSED\n"
        "FAILED tests/test_a.py::test_y - AssertionError: boom\n"
        "ERROR tests/test_b.py::test_z\n"
        "FAILED tests/test_a.py::test_y - AssertionError: boom\n"
    )
    assert failed_tests(output) == ["tests/test_a.py::test_y", "tests/test_b.py::test_z"]


def test_the_prompt_names_the_previous_failure_and_the_attempt(tmp_path: Path) -> None:
    prompt = build_repair_prompt(
        _finding("F-CALC-1", "calculator.py"),
        worktree=tmp_path,
        allowed=["calculator.py"],
        manifest=["calculator.py", "formatter.py"],
        feedback="Diff policy violation (test integrity): test file 'tests/test_a.py' was deleted.",
        attempt=2,
        max_attempts=2,
    )
    assert "PREVIOUS ATTEMPT FAILED (attempt 1 of at most 2 for this model)" in prompt
    assert "test file 'tests/test_a.py' was deleted" in prompt
    assert "- calculator.py" in prompt and "formatter.py" in prompt


# --- the project setting -------------------------------------------------------------------------------


def test_fix_mode_defaults_to_headless_and_is_validated(tmp_path: Path) -> None:
    db_path, _token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    with connect(db_path) as conn:
        assert get_settings(conn, "calc")["fix_mode"] == "headless"
        assert set_settings(conn, "calc", fix_mode="chat")["fix_mode"] == "chat"
        with pytest.raises(ValueError, match="fix_mode"):
            set_settings(conn, "calc", fix_mode="sometimes")
        conn.commit()


def test_fix_mode_chat_keeps_the_chat_agent_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import cli

    db_path, _token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "events.jsonl")

    assert cli._repair_factory("calc") is not None  # headless by default: the repair loop fixes the finding
    with connect(db_path) as conn:
        set_settings(conn, "calc", fix_mode="chat")
        conn.commit()
    assert cli._repair_factory("calc") is None  # chat: remediation_fn stays None, the agent edits the worktree
    assert cli._repair_factory("unknown-project") is None  # an unreadable project leaves the executor's error


def test_the_repair_factory_passes_the_project_reserve_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project that allows reserve models can use them for a repair: the setting reaches the write dispatch."""
    from agi_maestro import cli, dispatch_bridge

    db_path, _token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "events.jsonl")
    session = {"run_id": "RUN-EXEC-1", "exec_id": "EXEC-1", "worktree_path": str(tmp_path / "worktree")}

    assert cli._repair_factory("calc")(session).allow_reserve is False  # the default: ACTIVE candidates only

    with connect(db_path) as conn:
        set_settings(conn, "calc", allow_reserve_models=True)
        conn.commit()

    worker = cli._repair_factory("calc")(session)
    assert worker.allow_reserve is True

    seen: dict[str, Any] = {}

    def fake_dispatch_write(db_path_: Path, **kwargs: Any) -> str:
        seen.update(kwargs)
        return "dispatched"

    monkeypatch.setattr(dispatch_bridge, "dispatch_write", fake_dispatch_write)
    assert worker._dispatch(prompt="p", decision=object(), cwd=tmp_path, finding={"fingerprint": "fp"}) == "dispatched"
    assert seen["allow_reserve"] is True


# --- escalation (ADR 0012 §7) ---------------------------------------------------------------------------

def _escalation_item(
    edit: Any = _fix_calculator,
    *,
    ref: str = ESCALATION_WRITER,
    family: str = "claude",
    line: str = "opus",
) -> dict[str, Any]:
    """One scripted escalation answer: the advisor's model writes the fix."""
    return {"edit": edit, "ref": ref, "family": family, "line": line}


def _review_outcome(ref: str = STANDARD_FALLBACK) -> DispatchOutcome:
    """An approving ``DIFF_REVIEW`` answer, as the built-in reviewer's dispatch returns it."""
    answer = {"verdict": "approve", "reasons": ["the fix is right"], "issues": []}
    result = DispatchResult(
        status=DispatchStatus.OK,
        requested_model=ref,
        observed_model=ref,
        observed_family="glm",
        observed_line="glm-5-3",
        attestation=AttestationLevel.CLI_STREAM,
        text=json.dumps(answer),
        structured_output=answer,
        session_id="conv-review-1",
    )
    return DispatchOutcome(
        ok=True,
        result=result,
        ref=ref,
        independence=IndependenceLevel.FAMILY,
        attempts=(Attempt(ref=ref, status=DispatchStatus.OK),),
        reason=f"accepted {ref}",
    )


def test_escalate_never_gives_up_as_before(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed()] + [_passed()] * 4),
        settings=RepairSettings(escalate="never"),
    )

    assert result["status"] == "ROLLED_BACK"
    assert len(writer.calls) == 4  # two candidates, two attempts each, and no escalation
    assert all("escalation" not in call for call in writer.calls)
    assert _one(
        db_path, "SELECT status, escalated FROM finding_repair_records WHERE finding_id='F-CALC-1'"
    ) == ("ROLLED_BACK", 0)


def test_escalate_ask_records_needs_escalation_with_the_command(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])

    result = _run(
        tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed()] + [_passed()] * 4)
    )

    assert len(writer.calls) == 4  # the default "ask" never dispatches an escalation
    assert all("escalation" not in call for call in writer.calls)
    assert result["findings"][0]["status"] == "NEEDS_ESCALATION"
    assert result["findings"][0]["escalation_command"] == (
        "agimaestro execute-approved --project calc --escalate"
    )
    record = _one(
        db_path,
        "SELECT status, final_writer, escalated, attempts_json FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    assert record[0] == "NEEDS_ESCALATION" and record[1] is None and record[2] == 0
    assert len(json.loads(record[3])) == 4
    # The finding stays OPEN, so the escalation run can pick it up.
    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-CALC-1'")[0] == "OPEN"


def test_escalate_auto_runs_the_escalation_cycle_and_commits(tmp_path: Path) -> None:
    db_path, token, _repo, base_commit = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)] + [_escalation_item()])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),  # the baseline, then the escalated attempt
        settings=RepairSettings(escalate="auto"),
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    assert len(writer.calls) == 5
    assert all("escalation" not in call for call in writer.calls[:-1])
    assert writer.calls[-1]["escalation"] is True
    review = result["review"]
    assert "divisor cannot be zero" in _branch_file(_repo, review["branch"], "calculator.py")
    assert review["commit"] != base_commit  # the escalated fix is committed like any other
    record = _one(
        db_path,
        "SELECT status, final_writer, escalated, attempts_json FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    assert record[0] == "VERIFIED" and record[1] == ESCALATION_WRITER and record[2] == 1
    attempts = json.loads(record[3])
    assert [a["outcome"] for a in attempts] == ["VIOLATION"] * 4 + ["VERIFIED"]
    assert [bool(a.get("escalated")) for a in attempts] == [False] * 4 + [True]
    # The execution report names the escalated writer, so a caller never has to read the record to find it.
    assert result["findings"][0]["final_writer"] == ESCALATION_WRITER
    assert result["findings"][0]["escalated"] is True


def test_escalation_attempts_are_pinned_to_the_next_escalation_candidate(tmp_path: Path) -> None:
    """A candidate that used its ``max_attempts`` is not offered again: the next escalated attempt is pinned to the
    next escalation candidate (ADR 0012 §7)."""
    db_path, token, _repo, _base = _prepare(
        tmp_path,
        [_finding("F-CALC-1", "calculator.py")],
        escalation=True,
        escalation_models=[ESCALATION_MODEL, SECOND_ESCALATION_MODEL],
    )
    writer = FakeWriter(
        [{"edit": _fix_calculator_with_print} for _ in range(4)]
        + [
            _escalation_item(_fix_calculator_with_print),
            _escalation_item(_fix_calculator_with_print),
            _escalation_item(_fix_calculator, ref=SECOND_ESCALATION_WRITER, line="sonnet"),
        ]
    )

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),  # the baseline, then the accepted escalated attempt
        settings=RepairSettings(escalate="auto"),
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    escalation_calls = [call for call in writer.calls if call.get("escalation")]
    assert len(escalation_calls) == 3
    # Every escalated attempt is pinned to one candidate, in the snapshot's order: the first candidate twice (its
    # ``max_attempts``), then the second one.
    assert [
        (call["decision"].backend, call["decision"].selected_model.value) for call in escalation_calls
    ] == [("claude", "opus"), ("claude", "opus"), ("claude", "sonnet")]
    record = _one(
        db_path,
        "SELECT status, final_writer, escalated, attempts_json FROM finding_repair_records "
        "WHERE finding_id='F-CALC-1'",
    )
    assert record[0] == "VERIFIED" and record[1] == SECOND_ESCALATION_WRITER and record[2] == 1
    attempts = json.loads(record[3])
    # The attempts are counted per escalation candidate: two for the first, one for the second.
    assert [a["model"] for a in attempts] == [
        STANDARD_WRITER,
        STANDARD_WRITER,
        STANDARD_FALLBACK,
        STANDARD_FALLBACK,
        ESCALATION_WRITER,
        ESCALATION_WRITER,
        SECOND_ESCALATION_WRITER
    ]
    assert [a["outcome"] for a in attempts] == ["VIOLATION"] * 6 + ["VERIFIED"]


def test_escalate_auto_without_an_escalation_model_leaves_the_finding_for_the_user(
    tmp_path: Path,
) -> None:
    """No ESCALATION row in the snapshot: "auto" cannot escalate, so it records the command like "ask"."""
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed()] + [_passed()] * 4),
        settings=RepairSettings(escalate="auto"),
    )

    assert len(writer.calls) == 4
    assert result["findings"][0]["status"] == "NEEDS_ESCALATION"
    assert _one(
        db_path, "SELECT status FROM finding_repair_records WHERE finding_id='F-CALC-1'"
    )[0] == "NEEDS_ESCALATION"


def test_the_review_of_an_escalated_fix_is_independent_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reviewer is chosen against the escalated writer, not against a regular candidate."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)] + [_escalation_item()])
    seen: list[dict[str, Any]] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs)
        return _review_outcome()

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),
        settings=RepairSettings(escalate="auto"),
        review_fn=None,  # the built-in cross-family reviewer
    )

    assert result["status"] == "COMPLETED"
    assert len(seen) == 1
    primary = seen[0]["primary"]
    assert (primary.family, primary.line) == ("claude", "opus")  # the escalated writer
    assert primary.attestation is AttestationLevel.CLI_STREAM
    assert seen[0]["required_independence"] is IndependenceLevel.FAMILY
    assert seen[0]["task_type"] is TaskType.DIFF_REVIEW
    assert seen[0]["cwd"] == Path(result["worktree_path"])  # the review reads the worktree the fix is in


def test_execute_approved_escalate_reruns_a_needs_escalation_finding(tmp_path: Path) -> None:
    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    first = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])
    result = _run(
        tmp_path, db_path, token, writer=first, tests=FakeTests([_passed()] + [_passed()] * 4)
    )
    assert result["findings"][0]["status"] == "NEEDS_ESCALATION"

    # The same human approval applies: a new token for the same run, and only the NEEDS_ESCALATION finding runs.
    auth = authorize_execution(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    )
    second = FakeWriter([_escalation_item()])
    result = _run(
        tmp_path,
        db_path,
        auth["approval_token"],
        writer=second,
        tests=FakeTests([_passed(), _passed()]),
        escalation=True,
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    assert len(second.calls) == 1 and second.calls[0]["escalation"] is True
    # The record is per execution (ADR 0012 §9): the escalation run's own row is the one that says VERIFIED.
    assert _one(
        db_path,
        "SELECT status, final_writer, escalated FROM finding_repair_records "
        "WHERE exec_id=? AND finding_id='F-CALC-1'",
        result["exec_id"],
    ) == ("VERIFIED", ESCALATION_WRITER, 1)
    # The first execution's NEEDS_ESCALATION row stays, but the finding is no longer selected for --escalate.
    from agi_maestro.executor import _needs_escalation_finding_ids

    with connect(db_path) as conn:
        assert _needs_escalation_finding_ids(
            conn, project_key="calc", run_id="RUN-EXEC-1", approved=["F-CALC-1"]
        ) == []


def test_execute_approved_escalate_without_a_needs_escalation_finding_is_rejected(
    tmp_path: Path,
) -> None:
    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])
    _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed()] + [_passed()] * 4),
        settings=RepairSettings(escalate="never"),
    )

    auth = authorize_execution(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    )
    with pytest.raises(RuntimeError, match="NEEDS_ESCALATION"):
        _run(
            tmp_path,
            db_path,
            auth["approval_token"],
            writer=FakeWriter([]),
            tests=FakeTests([]),
            escalation=True,
        )


def test_the_escalation_filter_keeps_only_needs_escalation_findings(tmp_path: Path) -> None:
    from agi_maestro.executor import _needs_escalation_finding_ids

    db_path, token, _repo, _base = _prepare(
        tmp_path, [_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = FakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])
    _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed()] + [_passed()] * 4))

    with connect(db_path) as conn:
        assert _needs_escalation_finding_ids(
            conn, project_key="calc", run_id="RUN-EXEC-1", approved=["F-CALC-1", "F-OTHER"]
        ) == ["F-CALC-1"]
        assert _needs_escalation_finding_ids(
            conn, project_key="calc", run_id="RUN-OTHER", approved=["F-CALC-1"]
        ) == []


# --- the tracked secret files stay out of every writer's sight ----------------------------------------------------------


def test_no_writer_sees_a_tracked_secret_the_test_runs_put_back(tmp_path: Path) -> None:
    """The baseline and every attempt's tests restore the tracked fixtures; the next writer must not find them."""
    from agi_maestro import executor

    repo_dir = tmp_path / "sample_repo"
    _create_isolated_git_repo(repo_dir)
    (repo_dir / "fixtures").mkdir()
    (repo_dir / "fixtures" / "server.pem").write_text("a tracked test certificate", encoding="utf-8")
    for args in (["add", "-A"], ["commit", "-q", "-m", "a tracked fixture"]):
        subprocess.run(["git", "-C", str(repo_dir), "-c", "user.name=t", "-c", "user.email=t@localhost", *args],
                       check=True, capture_output=True)
    head = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()
    findings = [_finding("F-CALC-1", "calculator.py"),
                _finding("F-FMT-1", "formatter.py", symbol="greet", line_start=1, line_end=2,
                         evidence="return f'Hello, {name}'", recommendation="Strip name before formatting")]
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head, findings)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS, escalation=None)
    seen: list[bool] = []

    def watching(edit: Any) -> Any:
        def apply(worktree: Path) -> None:
            seen.append((worktree / "fixtures" / "server.pem").exists())
            edit(worktree)
        return apply

    results = [_passed(), _failed("tests/test_calc.py::test_divide"), _passed(), _passed()]
    in_tests: list[bool] = []

    def run_tests(worktree: Path) -> dict[str, Any]:
        executor.restore_sanitized_tracked_paths(worktree)  # what the real runner does before the suite
        in_tests.append((worktree / "fixtures" / "server.pem").is_file())
        return results.pop(0)

    result = _run(
        tmp_path, db_path, token, tests=run_tests,  # type: ignore[arg-type]
        writer=FakeWriter([{"edit": watching(_fix_calculator)}, {"edit": watching(_fix_calculator)},
                           {"edit": watching(_fix_formatter)}]),
    )

    assert result["verified_finding_ids"] == ["F-CALC-1", "F-FMT-1"]
    assert seen == [False, False, False]
    assert in_tests == [True] * 4
    assert _branch_file(repo_dir, result["review"]["branch"], "fixtures/server.pem") == "a tracked test certificate"


# --- the repair worker reads git output as UTF-8 (Windows legacy code pages) ------------------------------------------

def test_the_manifest_and_the_review_diff_decodes_git_output_as_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git ls-files``/``git diff`` decoded with the host code page: a UTF-8 file broke the review prompt."""
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(args: Any, **kwargs: Any) -> Any:
        argv = [str(a) for a in args]
        calls.append((argv, dict(kwargs)))
        out = ""
        if "ls-files" in argv and "--others" not in argv:
            out = "src/mod.py\n"
        elif "ls-files" in argv:
            out = ""
        elif "diff" in argv:
            out = "--- a/src/mod.py\n+++ b/src/mod.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    monkeypatch.setattr(repair.subprocess, "run", fake_run)

    assert repair.worktree_manifest(tmp_path) == ["src/mod.py"]
    assert "+x = 2" in repair.diff_for_review(tmp_path)
    assert calls, "no git call was recorded"
    missing = [argv for argv, kwargs in calls
               if kwargs.get("encoding") != "utf-8" or kwargs.get("errors") != "replace"]
    assert missing == []
