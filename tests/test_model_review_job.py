"""Tests for the ``model_review`` Engine job, ``cli_versions`` trigger, ``model_review.latest``, and CLI command."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agi_maestro import budget, cli, cli_versions, db, model_ops, model_review
from agi_maestro.engine import jobs, kinds
from agi_maestro.engine import model_review as engine_model_review
from agi_maestro.engine.model_check import MODEL_CHECK_KIND


def _init_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "database" / "agi-maestro.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db.initialize(db_path)
    return db_path


def _ctx(db_path: Path, tmp_path: Path, payload: dict | None = None) -> kinds.JobContext:
    job = jobs.enqueue(db_path, engine_model_review.MODEL_REVIEW_KIND, payload=payload or {"reasons": ["first review"]})
    return kinds.JobContext(
        job=job,
        db_path=db_path,
        app_home=tmp_path,
    )


def test_model_review_kind_registered_max_concurrent_one() -> None:
    handler = kinds.get(engine_model_review.MODEL_REVIEW_KIND)
    assert handler is not None
    assert handler.max_concurrent == 1


def test_enqueue_model_review_dedupes_by_date(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    first = engine_model_review.enqueue_model_review(db_path, reasons=["model added: agy:m1"], date="2026-12-22")
    second = engine_model_review.enqueue_model_review(db_path, reasons=["model added: agy:m2"], date="2026-12-22")
    third = engine_model_review.enqueue_model_review(db_path, reasons=["model added: agy:m3"], date="2026-12-23")

    assert first["dedupe_key"] == "model_review:2026-12-22"
    assert first["deduplicated"] is False
    assert second["job_id"] == first["job_id"]
    assert second["deduplicated"] is True
    assert third["job_id"] != first["job_id"]
    assert third["dedupe_key"] == "model_review:2026-12-23"


def test_handler_reads_index_runs_review_and_proposes(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    ctx = _ctx(db_path, tmp_path, {"reasons": ["first review"]})
    calls: list[str] = []

    def fake_index(path: Path) -> dict:
        calls.append("index")
        raise RuntimeError("offline")

    def fake_run(path: Path, *, reasons: list[str]) -> dict:
        calls.append(f"review:{','.join(reasons)}")
        return {"review_id": "MR-1", "status": "FAILED", "reasons": reasons, "model": "claude:opus", "error": "boom"}

    def fake_propose(path: Path) -> dict:
        calls.append("propose")
        return {"status": "PROPOSED", "version_id": "RT-1"}

    with (
        patch("agi_maestro.model_evidence.run_program_read", side_effect=fake_index),
        patch("agi_maestro.model_review.run", side_effect=fake_run),
        patch("agi_maestro.model_ops.propose_document", side_effect=fake_propose),
    ):
        result = engine_model_review.model_review_handler(ctx)

    # A failed index read and a failed review still end with the proposal.
    assert calls == ["index", "review:first review", "propose"]
    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["index"]["status"] == "ERROR"
    assert result.result["review"]["status"] == "FAILED"
    assert result.result["proposal"]["version_id"] == "RT-1"


def test_handler_budget_exhausted_becomes_needs_attention(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    ctx = _ctx(db_path, tmp_path, {"reasons": ["weekly"]})
    exc = budget.BudgetExhausted("daily budget spent", command="agimaestro usage")

    with (
        patch("agi_maestro.model_evidence.run_program_read", return_value={"status": "OK"}),
        patch("agi_maestro.model_review.run", side_effect=exc),
        patch("agi_maestro.model_ops.propose_document") as mock_propose,
    ):
        result = engine_model_review.model_review_handler(ctx)

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "daily budget spent" in (result.reason or "")
    mock_propose.assert_not_called()


def test_model_review_latest_includes_applied_version(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    assert model_review.latest(db_path) is None

    plan = {
        "tiers": {
            "ENTRY": [{"ref": "agy:m1", "why": "fast"}],
            "STANDARD": [{"ref": "agy:m1", "why": "solid"}],
            "CRITICAL": [{"ref": "claude:m2", "why": "strong"}],
            "CATASTROPHIC": [{"ref": "claude:m2", "why": "strong"}],
        },
        "leave_out": [{"ref": "vibe:m3", "why": "slow"}],
        "notes": "balanced plan",
    }
    dropped = [{"tier": "ENTRY", "ref": "fake:x", "reason": "not_usable"}]
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO model_reviews(
                   review_id, created_at, status, reasons_json, facts_json, state_json,
                   plan_json, dropped_json, notes, turn_id, backend, model, error
               ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "MR-42",
                "2026-12-22T12:00:00.000000Z",
                model_review.ACCEPTED,
                json.dumps(["first review"]),
                "{}",
                "{}",
                json.dumps(plan),
                json.dumps(dropped),
                "balanced plan",
                "T-1",
                "claude",
                "claude:opus",
                None,
            ),
        )
        conn.execute(
            """INSERT INTO routing_table_versions(
                   version_id, host, status, assignments_json, rationale_json,
                   evidence_json, base_version, created_at
               ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "RT-99",
                "cli",
                "ACTIVE",
                "{}",
                "[]",
                json.dumps({"review_id": "MR-42"}),
                None,
                "2026-12-22T12:00:05.000000Z",
            ),
        )
        conn.commit()

    latest = model_review.latest(db_path)
    assert latest is not None
    assert latest["review_id"] == "MR-42"
    assert latest["status"] == model_review.ACCEPTED
    assert latest["reasons"] == ["first review"]
    assert latest["plan"] == plan
    assert latest["dropped"] == dropped
    assert latest["notes"] == "balanced plan"
    assert latest["model"] == "claude:opus"
    assert latest["applied"] == "RT-99"


def test_check_versions_triggers_review_when_due_and_no_model_check(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    backend = SimpleNamespace(name="claude", read_version=lambda: "1.0.0", list_models=lambda: [])
    events: list[tuple[str, dict]] = []
    queued: list[dict] = []

    def fake_log(event: str, **fields: object) -> None:
        events.append((event, dict(fields)))

    def fake_enqueue_review(db: Path, *, reasons: list[str], date: object = None) -> dict:
        queued.append({"reasons": reasons, "date": date})
        return {"job_id": "job-rev-1"}

    with patch("agi_maestro.model_review.due", return_value=["model added: agy:new"]):
        doc = cli_versions.check_versions(
            db_path,
            backends=[backend],
            now=now,
            log=fake_log,
            enqueue_review=fake_enqueue_review,
        )

    assert doc["review"] == {"reasons": ["model added: agy:new"], "job_id": "job-rev-1"}
    assert queued and queued[0]["reasons"] == ["model added: agy:new"]
    assert any(ev == "MODEL_REVIEW_DUE" and f.get("reasons") == ["model added: agy:new"] for ev, f in events)


def test_check_versions_skips_review_while_model_check_active(tmp_path: Path) -> None:
    db_path = _init_db(tmp_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    backend = SimpleNamespace(name="claude", read_version=lambda: "1.0.0", list_models=lambda: [])
    jobs.enqueue(db_path, MODEL_CHECK_KIND, payload={"backend": "claude", "version": "1.0.0"})
    queued: list[dict] = []

    with patch("agi_maestro.model_review.due", return_value=["first review"]):
        doc = cli_versions.check_versions(
            db_path,
            backends=[backend],
            now=now,
            enqueue_review=lambda db, **kw: queued.append(kw) or {"job_id": "nope"},
        )

    assert "review" not in doc
    assert queued == []


def test_format_model_review_contains_tiers_left_out_dropped_and_table() -> None:
    review = {
        "review_id": "MR-7",
        "status": "ACCEPTED",
        "created_at": "2026-12-22T12:00:00Z",
        "model": "claude:opus",
        "reasons": ["setup"],
        "notes": "kept two families",
        "plan": {
            "tiers": {
                "ENTRY": [{"ref": "agy:fast", "why": "cheap and quick"}],
                "STANDARD": [{"ref": "agy:mid", "why": "balanced"}],
                "CRITICAL": [{"ref": "claude:opus", "why": "best quality"}],
                "CATASTROPHIC": [{"ref": "claude:opus", "why": "best quality"}],
            },
            "leave_out": [{"ref": "vibe:old", "why": "failing"}],
        },
        "dropped": [{"tier": "ENTRY", "ref": "fake:model", "reason": "not_usable"}],
        "applied": "RT-7",
    }
    text = cli._format_model_review(review)
    assert "MR-7" in text
    assert "cheap and quick" in text
    assert "vibe:old" in text
    assert "fake:model" in text
    assert "applied as RT-7" in text


def test_models_ops_setup_steps_reflect_new_flow() -> None:
    assert model_ops.setup_steps() == ("index", "review", "propose")
    assert "review" in model_ops.OPERATIONS


def test_setup_prints_a_summary_for_a_person(tmp_path: Path, monkeypatch) -> None:
    from agi_maestro import cli, model_catalog

    monkeypatch.setattr(model_catalog, "routing_table_health", lambda db_path: {"tiers": [
        {"tier": "ENTRY", "candidates": [{"ref": "agy:m1", "advisor_reason": "fast"}, {"ref": "vibe:m2"}]}]})

    active = cli._format_models_setup({
        "review": {"status": "ACCEPTED"}, "proposal": {"status": "PROPOSAL", "version_id": "RT-1"},
        "auto_approval": {"status": "APPROVED", "version_id": "RT-1"}}, db_path=tmp_path / "x.db")
    waiting = cli._format_models_setup({
        "review": {"status": "SKIPPED", "reason": "NO_ADVISOR"},
        "proposal": {"status": "PROPOSAL", "version_id": "RT-2"}}, db_path=tmp_path / "x.db")

    assert "agy:m1 — fast" in active and "  - vibe:m2" in active and "RT-1 is active" in active
    assert "No advisor is set" in waiting and "models proposal approve RT-2" in waiting


def test_a_review_reads_the_eligibility_the_proposal_will_read(tmp_path: Path, monkeypatch) -> None:
    """The advisor must not rank models that only an outdated eligibility row still calls usable."""
    from agi_maestro import discovery, model_ops, model_review

    order: list[str] = []
    monkeypatch.setattr(discovery, "refresh_eligibility", lambda db_path, **kwargs: order.append("refresh"))
    monkeypatch.setattr(model_review, "run", lambda db_path, **kwargs: order.append("review") or {"status": "ACCEPTED"})
    db_path = _init_db(tmp_path)

    assert model_ops.run_review(db_path, reasons=["requested"]) == {"status": "ACCEPTED"}
    assert order == ["refresh", "review"]

    def broken(db_path: Path, **kwargs: object) -> None:
        raise ValueError("bad config")

    monkeypatch.setattr(discovery, "refresh_eligibility", broken)
    assert model_ops.run_review(db_path, reasons=["requested"]) == {"status": "ACCEPTED"}
