"""E3 repro phase candidate fallthrough (ADR 0014 §3 E3).

The repro phase walks the same ranked candidates as the fix cycle, up to ``[repair] max_attempts`` per candidate and
at most ``[repair] repro_max_candidates`` candidates (default 2, valid range 1-5). A candidate whose dispatch itself
fails (not OK, ``SCHEMA_INVALID``, unavailable, quota, auth or policy) uses one attempt and the phase moves to the
next candidate at once. The worktree is rolled back to the finding's checkpoint between attempts and candidates, and
the independent repro reviewer stays of a different family than the writer of the attempt being reviewed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import repair  # noqa: E402
from agi_maestro.backends.base import DispatchStatus  # noqa: E402
from agi_maestro.executor import execute_approved_findings  # noqa: E402
from agi_maestro.model_registry import model_family  # noqa: E402
from agi_maestro.repair import RepairWorker  # noqa: E402
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from dispatch_fakes import DEFAULT_CRITICAL, DEFAULT_VERIFIER, agy_backend, vibe_backend  # noqa: E402
from test_e3_repro import (  # noqa: E402
    FINDING_ID,
    GREEN_JUNIT,
    RED_JUNIT,
    REPRO_REL,
    REPRO_TEST,
    FakeContainerPytest,
    _branch_has,
    _e3_finding,
    _fake_reviewer,
    _setup,
    _write_repro,
)
from test_repair_loop import (  # noqa: E402
    ORIGINAL_FORMATTER,
    FakeTests,
    FakeWriter,
    _approving_review,
    _branch_file,
    _fix_calculator,
    _one,
    _passed,
    _run,
)

# DEFAULT_V2_TABLE's CRITICAL tier (HIGH findings): vibe:glm-5-3 first, agy:gemini-4-argon-medium second.
FIRST_CANDIDATE = DEFAULT_VERIFIER
SECOND_CANDIDATE = DEFAULT_CRITICAL


def _selected_ref(call: dict[str, Any]) -> str:
    """The candidate ref pinned on one writer call."""
    decision = call["decision"]
    return f"{decision.backend}:{decision.selected_model.value}"


def _run_with_backends(
    tmp_path: Path,
    db_path: Path,
    token: str,
    *,
    writer: FakeWriter,
    tests: FakeTests,
    backends: dict[str, Any],
    settings: RepairSettings | None = None,
) -> dict[str, Any]:
    """Run an execution whose repair worker uses ``backends`` for the real built-in repro reviewer."""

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
            review_fn=_approving_review,
            backends=backends,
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


def test_schema_invalid_moves_to_second_candidate_at_once_and_establishes_e3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"ok": False, "status": DispatchStatus.SCHEMA_INVALID},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    # First candidate used 1 attempt (SCHEMA_INVALID -> moved on immediately), second succeeded on attempt 1,
    # then 1 fix attempt.
    assert len(writer.calls) == 3
    assert _selected_ref(writer.calls[0]) == FIRST_CANDIDATE
    assert _selected_ref(writer.calls[1]) == SECOND_CANDIDATE
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"
    repro = json.loads(row[1])
    assert repro["path"] == REPRO_REL
    assert repro["writer"] == SECOND_CANDIDATE
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is True
    assert [(a["model"], a["outcome"]) for a in e3["attempts"]] == [
        (FIRST_CANDIDATE, "DISPATCH_FAILED"),
        (SECOND_CANDIDATE, "ESTABLISHED"),
    ]


def test_not_red_uses_max_attempts_then_second_candidate_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Candidate 1 writes a green test twice (1 container run per attempt); candidate 2 writes a red test (2 red
    # runs), then the fix cycle runs green twice.
    container = FakeContainerPytest([
        (0, GREEN_JUNIT),
        (0, GREEN_JUNIT),
        (1, RED_JUNIT),
        (1, RED_JUNIT),
        (0, GREEN_JUNIT),
        (0, GREEN_JUNIT),
    ])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 4
    assert [_selected_ref(call) for call in writer.calls[:3]] == [
        FIRST_CANDIDATE,
        FIRST_CANDIDATE,
        SECOND_CANDIDATE,
    ]
    assert "PREVIOUS ATTEMPT FAILED" in writer.calls[1]["prompt"]
    assert "PREVIOUS ATTEMPT FAILED" not in writer.calls[2]["prompt"]
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"
    assert json.loads(row[1])["writer"] == SECOND_CANDIDATE
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert [(a["model"], a["outcome"]) for a in e3["attempts"]] == [
        (FIRST_CANDIDATE, "NOT_RED"),
        (FIRST_CANDIDATE, "NOT_RED"),
        (SECOND_CANDIDATE, "ESTABLISHED"),
    ]


def test_both_candidates_fail_repairs_as_e2_and_reason_names_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Candidate 1 fails dispatch (1 attempt); candidate 2 writes a green test twice (2 attempts).
    container = FakeContainerPytest([(0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"ok": False, "status": DispatchStatus.SCHEMA_INVALID},
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E2" and row[1] is None
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is False
    assert f"{FIRST_CANDIDATE} (1 attempt:" in e3["reason"]
    assert "SCHEMA_INVALID" in e3["reason"]
    assert f"{SECOND_CANDIDATE} (2 attempts:" in e3["reason"]
    assert [(a["model"], a["outcome"]) for a in e3["attempts"]] == [
        (FIRST_CANDIDATE, "DISPATCH_FAILED"),
        (SECOND_CANDIDATE, "NOT_RED"),
        (SECOND_CANDIDATE, "NOT_RED"),
    ]


def test_repro_max_candidates_one_keeps_single_candidate_behaviour(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),
        settings=RepairSettings(repro_max_candidates=1),
    )

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 3  # 2 repro attempts on candidate 1, then 1 fix attempt
    assert [_selected_ref(call) for call in writer.calls[:2]] == [FIRST_CANDIDATE, FIRST_CANDIDATE]
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E2" and row[1] is None
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is False
    assert FIRST_CANDIDATE in e3["reason"]
    assert SECOND_CANDIDATE not in e3["reason"]


def test_repro_reviewer_is_never_the_writers_family_for_the_second_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real _dispatch_repro_review against fake backends: candidate 1 (vibe:glm-5-3) fails dispatch, candidate 2
    # (agy:gemini-4-argon-medium, family gemini) writes the repro, so the reviewer must come from another family
    # (vibe:glm-5-3, family glm) and never from agy/gemini.
    agy = agy_backend([{"verdict": "approve", "reason": "checks the claimed defect"}])
    vibe = vibe_backend([{"verdict": "approve", "reason": "checks the claimed defect"}])
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"ok": False, "status": DispatchStatus.SCHEMA_INVALID, "family": "glm", "line": "glm-5-3"},
        {"edit": _write_repro, "family": "gemini", "line": "gemini-4-argon"},
        {"edit": _fix_calculator, "family": "glm", "line": "glm-5-3"},
    ])

    result = _run_with_backends(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),
        backends={"agy": agy, "vibe": vibe},
    )

    assert result["status"] == "COMPLETED"
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"
    repro = json.loads(row[1])
    assert repro["writer"] == SECOND_CANDIDATE
    assert repro["reviewer"] == FIRST_CANDIDATE
    assert model_family(repro["reviewer"]) != model_family(repro["writer"])
    assert len(vibe.requests) == 1
    assert len(agy.requests) == 0


def test_worktree_is_rolled_back_between_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def _dirty_first_attempt(worktree: Path) -> None:
        _write_repro(worktree)
        (worktree / "stray_from_first.py").write_text("leftover = True\n", encoding="utf-8")
        (worktree / "formatter.py").write_text("def greet(name):\n    return 'tampered'\n", encoding="utf-8")

    def _check_clean_then_write_repro(worktree: Path) -> None:
        seen["stray_exists"] = (worktree / "stray_from_first.py").exists()
        seen["repro_exists"] = (worktree / REPRO_REL).exists()
        seen["formatter"] = (worktree / "formatter.py").read_text(encoding="utf-8")
        _write_repro(worktree)

    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"edit": _dirty_first_attempt, "ok": False, "status": DispatchStatus.SCHEMA_INVALID},
        {"edit": _check_clean_then_write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert seen == {
        "stray_exists": False,
        "repro_exists": False,
        "formatter": ORIGINAL_FORMATTER,
    }
    branch = result["review"]["branch"]
    assert not _branch_has(repo, branch, "stray_from_first.py")
    assert _branch_file(repo, branch, "formatter.py") == ORIGINAL_FORMATTER
    assert _branch_file(repo, branch, REPRO_REL) == REPRO_TEST


def test_runner_exception_rolls_back_repro_file_before_propagating(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    real_repro_runner = repair.RepairWorker._repro_runner
    raised_once = {"done": False}

    def _flaky_repro_runner(self: RepairWorker) -> Any:
        inner = real_repro_runner(self)

        def _runner(repro_rel: str) -> dict[str, Any]:
            if not raised_once["done"]:
                raised_once["done"] = True
                raise RuntimeError("container runner crashed")
            return inner(repro_rel)

        return _runner

    def _check_clean_after_exception_then_write_repro(worktree: Path) -> None:
        seen["repro_exists_on_retry"] = (worktree / REPRO_REL).exists()
        _write_repro(worktree)

    monkeypatch.setattr(repair.RepairWorker, "_repro_runner", _flaky_repro_runner)
    writer = FakeWriter([
        {"edit": _write_repro},
        {"edit": _check_clean_after_exception_then_write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert seen == {"repro_exists_on_retry": False}
    row = _one(db_path, "SELECT evidence_class FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"


def test_unavailable_repro_review_is_recorded_as_review_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    # Empty backends: _dispatch_repro_review cannot dispatch any independent reviewer and returns unavailable.
    writer = FakeWriter([
        {"edit": _write_repro, "family": "glm", "line": "glm-5-3"},
        {"edit": _fix_calculator, "family": "gemini", "line": "gemini-4-argon"},
    ])

    result = _run_with_backends(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=FakeTests([_passed(), _passed()]),
        backends={},
        settings=RepairSettings(repro_max_candidates=1, max_attempts=1),
    )

    assert result["status"] == "COMPLETED"
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E2" and row[1] is None
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert [(a["model"], a["outcome"]) for a in e3["attempts"]] == [
        (FIRST_CANDIDATE, "REVIEW_UNAVAILABLE"),
    ]


def test_give_up_reason_names_both_candidates_even_with_long_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    long_reason = "rejected because " + ("x" * repair.MAX_FEEDBACK_CHARS)
    monkeypatch.setattr(
        repair.RepairWorker,
        "_dispatch_repro_review",
        _fake_reviewer([
            {"approved": False, "verdict": "reject", "reviewer": "fake:rev", "reason": long_reason}
            for _ in range(4)
        ]),
    )
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)] * 4)
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is False
    assert FIRST_CANDIDATE in e3["reason"]
    assert SECOND_CANDIDATE in e3["reason"]


def test_fallthrough_writer_outside_ranked_does_not_consume_candidate_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Candidate 1 runs attempt 1 as itself (NOT_RED), then attempt 2 falls through to a reserve model outside
    # ranked (NOT_RED). Candidate 2 must still be offered its slot and establish E3.
    container = FakeContainerPytest([
        (0, GREEN_JUNIT),
        (0, GREEN_JUNIT),
        (1, RED_JUNIT),
        (1, RED_JUNIT),
        (0, GREEN_JUNIT),
        (0, GREEN_JUNIT),
    ])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    writer = FakeWriter([
        {"edit": _write_repro},
        {"edit": _write_repro, "ref": "reserve:model-outside-ranked"},
        {"edit": _write_repro},
        {"edit": _fix_calculator},
    ])

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert [_selected_ref(call) for call in writer.calls[:3]] == [
        FIRST_CANDIDATE,
        FIRST_CANDIDATE,
        SECOND_CANDIDATE,
    ]
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"
    assert json.loads(row[1])["writer"] == SECOND_CANDIDATE
