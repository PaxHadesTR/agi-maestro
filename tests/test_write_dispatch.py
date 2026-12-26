"""Write dispatch: file tools only, confined to the request's cwd (ADR 0012 §2).

A write task goes only to a backend whose ``write_mode`` is ``FILE_TOOLS``; every other candidate is skipped with
``NO_WRITE_MODE`` and recorded when the walk reaches it. Read tasks keep their own filter, unchanged. Fakes only:
``conftest`` sets ``AGI_MAESTRO_SKIP_BACKENDS=1``, so no agent CLI runs.
"""

from __future__ import annotations

import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.backends.base import AttestationLevel, Eligibility, WriteMode  # noqa: E402
from agi_maestro.discovery import latest_snapshot  # noqa: E402
from agi_maestro.dispatch_bridge import (  # noqa: E402
    dispatch_structured,
    dispatch_write,
    escalation_candidates,
)
from agi_maestro.model_policy import (  # noqa: E402
    ModelRef,
    ModelRoutingDecision,
    ReasoningLevel,
    TaskRisk,
    TaskType,
)
from dispatch_fakes import FakeBackend, add_snapshot, agy_backend, make_result, vibe_backend  # noqa: E402

AGY_WRITER = "agy:gemini-4-hydrogen-high"  # family gemini, line gemini-4-hydrogen
VIBE_WRITER = "vibe:glm-5-3"               # family glm, line glm-5-3
SNAPSHOT_MODELS = [
    (AGY_WRITER, "gemini", "gemini-4-hydrogen"),
    (VIBE_WRITER, "glm", "glm-5-3"),
]
WRITE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"files_changed": {"type": "array", "items": {"type": "string"}}},
    "required": ["files_changed"],
}
WRITE_ANSWER: dict[str, Any] = {"files_changed": ["src/app.py"]}


def _decision(selected: str, alternatives: tuple[str, ...] = ()) -> ModelRoutingDecision:
    return ModelRoutingDecision(
        selected_model=ModelRef(selected),
        reasoning_level=ReasoningLevel.HIGH,
        task_type=TaskType.REPAIR_WORKER,
        task_risk=TaskRisk.NORMAL,
        decision_reason="test",
        backend=selected.partition(":")[0],
        alternatives=alternatives,
    )


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchone()
    finally:
        conn.close()


def _dispatch(
    db_path: Path,
    decision: ModelRoutingDecision,
    backends: dict[str, Any],
    *,
    write: bool,
    cwd: Path,
    escalation: bool = False,
) -> Any:
    """One structured task through the dispatcher: ``dispatch_write`` or ``dispatch_structured``.

    ``escalation`` belongs to the write path only (ADR 0012 §7): a read task has no escalation, so
    ``dispatch_structured`` is called without it.
    """
    common: dict[str, Any] = dict(
        task_type=TaskType.REPAIR_WORKER,
        decision=decision,
        prompt="Fix the finding.",
        cwd=cwd,
        schema=WRITE_SCHEMA,
        timeout_seconds=120,
        audit_run_id=None,
        snapshot=latest_snapshot(db_path),
        backends=backends,
        allow_reserve=False,
    )
    if write:
        return dispatch_write(db_path, escalation=escalation, **common)
    return dispatch_structured(db_path, **common)


def test_a_write_task_skips_a_none_backend_and_dispatches_to_a_file_tools_one(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    vibe = vibe_backend(
        [make_result(VIBE_WRITER, family="glm", line="glm-5-3", payload=WRITE_ANSWER)],
        write_mode=WriteMode.FILE_TOOLS,
    )
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(
        db_path, _decision(AGY_WRITER, (VIBE_WRITER,)), {"agy": agy, "vibe": vibe}, write=True, cwd=repo
    )

    assert outcome.ok is True and outcome.ref == VIBE_WRITER
    assert agy.requests == []  # never dispatched: agy cannot keep an edit to the file tools
    assert [request.model_ref for request in vibe.requests] == [VIBE_WRITER]
    assert vibe.requests[0].read_only is False
    assert vibe.requests[0].cwd == repo
    assert _one(
        db_path, "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE requested_model=?", AGY_WRITER
    ) == ("SKIPPED", "NO_WRITE_MODE")
    assert _one(
        db_path, "SELECT dispatch_status FROM model_dispatches WHERE requested_model=?", VIBE_WRITER
    ) == ("OK",)


def test_a_read_task_is_unchanged_by_write_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)
    # agy reports write_mode NONE and is still the read candidate: the write filter is a property of the task.
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    vibe = vibe_backend([], write_mode=WriteMode.FILE_TOOLS)
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(
        db_path, _decision(AGY_WRITER, (VIBE_WRITER,)), {"agy": agy, "vibe": vibe}, write=False, cwd=repo
    )

    assert outcome.ok is True and outcome.ref == AGY_WRITER
    assert [request.model_ref for request in agy.requests] == [AGY_WRITER]
    assert agy.requests[0].read_only is True
    assert vibe.requests == []


def test_a_read_task_still_skips_a_backend_without_read_only_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)
    # FILE_TOOLS does not make a backend a read candidate: read-only mode is its own capability.
    vibe = vibe_backend([], read_only_mode=False, write_mode=WriteMode.FILE_TOOLS)
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(
        db_path, _decision(VIBE_WRITER, (AGY_WRITER,)), {"agy": agy, "vibe": vibe}, write=False, cwd=repo
    )

    assert outcome.ok is True and outcome.ref == AGY_WRITER
    assert vibe.requests == []
    assert _one(
        db_path, "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE requested_model=?", VIBE_WRITER
    ) == ("SKIPPED", "READ_ONLY_UNSUPPORTED")


# --- escalation (ADR 0012 §7) -------------------------------------------------------------------------

def test_escalation_candidates_are_the_snapshot_escalation_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS, escalation=[("claude:opus", "claude", "opus")])

    candidates = escalation_candidates(db_path)

    assert [candidate.ref for candidate in candidates] == ["claude:opus"]
    assert candidates[0].eligibility is Eligibility.ESCALATION
    assert (candidates[0].info.family, candidates[0].info.line) == ("claude", "opus")
    assert escalation_candidates(tmp_path / "missing.db") == []


def test_an_escalation_write_uses_only_the_escalation_candidate(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS, escalation=[("claude:opus", "claude", "opus")])
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    claude = FakeBackend(
        "claude",
        [make_result("claude:opus", family="claude", line="opus", payload=WRITE_ANSWER)],
        attestation=AttestationLevel.CLI_STREAM,
        write_mode=WriteMode.FILE_TOOLS,
    )
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(
        db_path,
        _decision(AGY_WRITER, (VIBE_WRITER,)),
        {"agy": agy, "claude": claude},
        write=True,
        cwd=repo,
        escalation=True,
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert agy.requests == []  # the regular candidates are not offered again
    assert [request.model_ref for request in claude.requests] == ["claude:opus"]
    assert claude.requests[0].read_only is False
    assert _one(
        db_path, "SELECT dispatch_status FROM model_dispatches WHERE requested_model='claude:opus'"
    ) == ("OK",)


def test_an_escalation_write_starts_at_the_pinned_candidate(tmp_path: Path) -> None:
    """The repair loop pins every escalated attempt: the candidates before the pinned one used their attempts."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(
        db_path,
        SNAPSHOT_MODELS,
        escalation=[("claude:opus", "claude", "opus"), ("claude:sonnet", "claude", "sonnet")],
    )
    claude = FakeBackend(
        "claude",
        [make_result("claude:sonnet", family="claude", line="sonnet", payload=WRITE_ANSWER)],
        attestation=AttestationLevel.CLI_STREAM,
        write_mode=WriteMode.FILE_TOOLS,
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    # What ``repair.pin_decision`` builds for the second escalation candidate.
    pinned = replace(_decision(AGY_WRITER, (VIBE_WRITER,)), selected_model=ModelRef("sonnet"), backend="claude")

    outcome = _dispatch(db_path, pinned, {"claude": claude}, write=True, cwd=repo, escalation=True)

    assert outcome.ok is True and outcome.ref == "claude:sonnet"
    assert [request.model_ref for request in claude.requests] == ["claude:sonnet"]  # opus is not offered again


def test_an_escalation_write_without_an_escalation_model_says_so(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(
        db_path, _decision(AGY_WRITER), {"agy": agy}, write=True, cwd=repo, escalation=True
    )

    assert outcome.ok is False and outcome.result is None
    assert "no ESCALATION model" in outcome.reason
    assert agy.requests == []


def test_a_write_task_with_no_write_candidate_has_a_clear_outcome(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = agy_backend([make_result(AGY_WRITER, family="gemini", line="gemini-4-hydrogen", payload=WRITE_ANSWER)])
    repo = tmp_path / "repo"
    repo.mkdir()

    outcome = _dispatch(db_path, _decision(AGY_WRITER), {"agy": agy}, write=True, cwd=repo)

    assert outcome.ok is False
    assert outcome.result is None and outcome.ref is None
    assert "No candidate can write" in outcome.reason
    assert "NO_WRITE_MODE" in outcome.reason
    assert agy.requests == []
    assert _one(
        db_path, "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE requested_model=?", AGY_WRITER
    ) == ("SKIPPED", "NO_WRITE_MODE")


# --- the escalation still finds the advisor's backend when its models are ACTIVE (ADR 0023 §1) ----------

def test_an_active_advisor_model_is_still_an_escalation_candidate(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0023 made the claude models ACTIVE; a fix that escalated must still reach them.

    The escalation's own backends are the advisor's, when they can write with the file tools — the same question the
    eligibility table asks (``eligibility.is_advisor_escalation``) — so an ``ACTIVE`` row of that backend is offered to
    an escalation dispatch, and a model of any other backend is not.
    """
    from agi_maestro import paths
    from agi_maestro.backends.base import Capabilities, Discovery, ModelInfo
    from agi_maestro.discovery import HostFacts, Snapshot, save_snapshot
    from agi_maestro.backends.base import EligibilityRow

    monkeypatch.setattr(paths, "load_config", lambda *a, **k: {"advisor": {"backend": "claude"}})
    db_path = tmp_path / "database" / "agi-maestro.db"
    models = [
        ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
    ]
    save_snapshot(
        db_path,
        Snapshot(
            taken_at="2026-12-21T00:00:00.000000Z",
            host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            discoveries=[Discovery(backend="claude", installed=True, logged_in=True),
                         Discovery(backend="vibe", installed=True, logged_in=True)],
            models=models,
            eligibility=[EligibilityRow(ref="claude:opus", state=Eligibility.ACTIVE),
                         EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE)],
            capabilities={
                "claude": Capabilities(read_only_mode=True, native_schema_output=False, read_only_search=True,
                                       attestation=AttestationLevel.CLI_STREAM, write_mode=WriteMode.FILE_TOOLS),
                "vibe": Capabilities(read_only_mode=True, native_schema_output=False, read_only_search=True,
                                     attestation=AttestationLevel.CLI_STREAM, write_mode=WriteMode.FILE_TOOLS),
            },
        ),
    )

    candidates = escalation_candidates(db_path)

    assert [candidate.ref for candidate in candidates] == ["claude:opus"]
    assert candidates[0].eligibility is Eligibility.ESCALATION


def test_without_an_advisor_backend_no_active_model_becomes_an_escalation_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agi_maestro import paths

    monkeypatch.setattr(paths, "load_config", lambda *a, **k: {})
    db_path = tmp_path / "database" / "agi-maestro.db"
    add_snapshot(db_path, SNAPSHOT_MODELS)

    assert escalation_candidates(db_path) == []
