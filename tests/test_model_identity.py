"""Tests for exact model identity behind refs (ADR 0024 §1)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import (
    alerts,
    budget,
    discovery,
    dispatch_bridge,
    model_check,
    model_evidence,
    model_identity,
    model_research,
)
from agi_maestro.backends.base import (
    AttestationLevel,
    Discovery,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityRow,
    ModelInfo,
)
from agi_maestro.db import MIGRATIONS, SCHEMA_VERSION, connect, initialize, record_model_dispatch
from agi_maestro.dispatcher import Attempt, Candidate, DispatchTask, TaskType
from agi_maestro.model_registry import current_host_app


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _store_discovery(db_path: Path, models: list[ModelInfo]) -> None:
    backends = sorted({m.backend for m in models})
    disc = [Discovery(backend=b, installed=True, logged_in=True) for b in backends]
    elig = [
        EligibilityRow(ref=m.ref, state=Eligibility.ACTIVE, reason=None)
        for m in models
    ]
    discovery.save_snapshot(
        db_path,
        discovery.Snapshot(
            taken_at="2026-12-22T12:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=4, memory_bytes=8_000_000_000),
            discoveries=disc,
            models=models,
            eligibility=elig,
        ),
    )


def _save_table(
    db_path: Path,
    assignments: dict[str, list[str]],
    families: dict[str, str] | None = None,
) -> None:
    evidence = {"candidates": {ref: {"family": fam} for ref, fam in (families or {}).items()}}
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by)
               VALUES('RT-1', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(assignments), json.dumps(evidence)),
        )
        conn.commit()


def _db_at_version_51(db_path: Path) -> None:
    """Create a database migrated only up to version 51 so migration 52 can be tested directly."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        for version, _desc, fn in MIGRATIONS:
            if version > 51:
                break
            fn(conn)
            conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()


# --- 1. Migration 52 & seeding from old model_dispatches rows --------------------------------------------------------

def test_migration_52_seeds_identities_from_old_dispatches(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    _db_at_version_51(db)

    with connect(db) as conn:
        # Old agy row without backend prefix, dispatch_status='SUCCESS'
        d1 = record_model_dispatch(
            conn,
            task_type="AUDIT",
            task_risk="NORMAL",
            requested_model="gemini-4-neon-high",
            observed_model="gemini-4-neon-high",
            dispatch_status="SUCCESS",
        )
        conn.execute("UPDATE model_dispatches SET created_at=? WHERE dispatch_id=?", ("2026-12-20T10:00:00+00:00", d1))

        # Claude alias answering 5-5 first, then 5-6 later
        d2 = record_model_dispatch(
            conn,
            task_type="AUDIT",
            task_risk="NORMAL",
            requested_model="claude:opus",
            observed_model="claude-opus-5-5",
            dispatch_status="OK",
        )
        conn.execute(
            "UPDATE model_dispatches SET created_at=?, attestation_level=? WHERE dispatch_id=?",
            ("2026-12-22T12:38:00+00:00", AttestationLevel.CLI_STREAM.value, d2),
        )
        d3 = record_model_dispatch(
            conn,
            task_type="AUDIT",
            task_risk="NORMAL",
            requested_model="claude:opus",
            observed_model="claude-opus-5-6",
            dispatch_status="OK",
        )
        conn.execute(
            "UPDATE model_dispatches SET created_at=?, attestation_level=? WHERE dispatch_id=?",
            ("2026-12-22T12:51:00+00:00", AttestationLevel.CLI_STREAM.value, d3),
        )

        # Failed row and REQUESTED_ONLY row must not be seeded
        d4 = record_model_dispatch(
            conn,
            task_type="AUDIT",
            task_risk="NORMAL",
            requested_model="claude:haiku",
            observed_model="claude-haiku-5-5",
            dispatch_status="FAILED",
        )
        conn.execute("UPDATE model_dispatches SET created_at=? WHERE dispatch_id=?", ("2026-12-22T12:00:00+00:00", d4))
        d5 = record_model_dispatch(
            conn,
            task_type="AUDIT",
            task_risk="NORMAL",
            requested_model="claude:sonnet",
            observed_model="claude-sonnet-5-5",
            dispatch_status="OK",
        )
        conn.execute(
            "UPDATE model_dispatches SET created_at=?, attestation_level=? WHERE dispatch_id=?",
            ("2026-12-22T12:00:00+00:00", AttestationLevel.REQUESTED_ONLY.value, d5),
        )
        conn.commit()

    out = initialize(db, backup=False)
    assert out["to_version"] == SCHEMA_VERSION
    assert any(m["version"] == 52 for m in out["applied"])

    cur = model_identity.current(db)
    assert cur == {
        "agy:gemini-4-neon-high": "gemini-4-neon-high",
        "claude:opus": "claude-opus-5-6",
    }
    assert "claude:haiku" not in cur
    assert "claude:sonnet" not in cur


# --- 2. Change reported once; failed or unattested dispatches record nothing -----------------------------------------

def test_record_reports_change_once(tmp_path: Path) -> None:
    db = _db(tmp_path)
    t1 = datetime(2026, 12, 22, 12, 38, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 22, 12, 51, tzinfo=timezone.utc)
    t3 = datetime(2026, 12, 22, 12, 55, tzinfo=timezone.utc)

    # First sighting is not a change
    assert model_identity.record(db, "claude:opus", "claude-opus-5-5", now=t1) is None
    assert model_identity.current(db) == {"claude:opus": "claude-opus-5-5"}

    # Switching to a new id reports the change once
    change = model_identity.record(db, "claude:opus", "claude-opus-5-6", now=t2)
    assert change is not None
    assert change["ref"] == "claude:opus"
    assert change["old_model_id"] == "claude-opus-5-5"
    assert change["new_model_id"] == "claude-opus-5-6"

    # Repeating the new id does not report a change again
    assert model_identity.record(db, "claude:opus", "claude-opus-5-6", now=t3) is None
    assert model_identity.current(db) == {"claude:opus": "claude-opus-5-6"}


def test_a_counted_failure_is_recorded_and_an_unattested_run_is_not(tmp_path: Path) -> None:
    """models-a-2: a counted failure attests the model that answered, an unattested run attributes nothing.

    Recording only successes left three failures of ``claude-opus-5-6`` under the ref's old identity, where
    ``model_outcomes`` never looked.
    """
    db = _db(tmp_path)
    info = ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus")
    candidate = Candidate(ref="claude:opus", info=info, eligibility=Eligibility.ACTIVE)
    task = DispatchTask(task_type=TaskType.PRIMARY_AUDIT, prompt="hi", cwd=tmp_path, timeout_seconds=60)

    # 1. Failed dispatch via dispatch_bridge.record_attempt -> the id the run attested is recorded
    failed_res = DispatchResult(
        status=DispatchStatus.FAILED,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        attestation=AttestationLevel.CLI_STREAM,
    )
    dispatch_bridge.record_attempt(
        db,
        task=task,
        candidate=candidate,
        result=failed_res,
        attempt=Attempt(ref="claude:opus", status=DispatchStatus.FAILED),
    )
    assert model_identity.current(db) == {"claude:opus": "claude-opus-5-6"}

    # 2. Unattested (REQUESTED_ONLY) dispatch via dispatch_bridge.record_attempt -> nothing recorded
    unattested_db = _db(tmp_path / "unattested")
    unattested_res = DispatchResult(
        status=DispatchStatus.OK,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        attestation=AttestationLevel.REQUESTED_ONLY,
    )
    dispatch_bridge.record_attempt(
        unattested_db,
        task=task,
        candidate=candidate,
        result=unattested_res,
        attempt=Attempt(ref="claude:opus", status=DispatchStatus.OK),
    )
    assert model_identity.current(unattested_db) == {}

    # 3. An unattested measurement -> nothing recorded either
    budget.record_measurement(unattested_db, pool="claude", model_ref="claude:opus", result=unattested_res)
    assert model_identity.current(unattested_db) == {}

    # 4. Successful attested dispatch via budget.record_measurement -> recorded!
    ok_res = DispatchResult(
        status=DispatchStatus.OK,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        attestation=AttestationLevel.CLI_STREAM,
    )
    budget.record_measurement(unattested_db, pool="claude", model_ref="claude:opus", result=ok_res)
    assert model_identity.current(unattested_db) == {"claude:opus": "claude-opus-5-6"}

    # 5. Successful attested dispatch via dispatch_bridge.record_attempt -> updates to new id
    ok_res_2 = DispatchResult(
        status=DispatchStatus.OK,
        requested_model="claude:opus",
        observed_model="claude-opus-5-7",
        attestation=AttestationLevel.CLI_STREAM,
    )
    dispatch_bridge.record_attempt(
        db,
        task=task,
        candidate=candidate,
        result=ok_res_2,
        attempt=Attempt(ref="claude:opus", status=DispatchStatus.OK),
    )
    assert model_identity.current(db) == {"claude:opus": "claude-opus-5-7"}


def test_identity_recording_failure_never_fails_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(model_identity, "record", boom)
    ok_res = DispatchResult(
        status=DispatchStatus.OK,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        attestation=AttestationLevel.CLI_STREAM,
    )
    # Must not raise
    budget.record_measurement(db, pool="claude", model_ref="claude:opus", result=ok_res)


# --- 3. Published leaderboard lookup & agy ref preservation ----------------------------------------------------------

def test_claude_opus_matches_5_6_and_stops_matching_5_5_while_agy_keeps_its_line(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _store_discovery(
        db,
        [
            ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
            ModelInfo(
                ref="agy:gemini-4-neon-high",
                provider_model_id="gemini-4-neon-high",
                family="gemini",
                line="gemini-4-neon",
                effort="high",
            ),
        ],
    )

    leaderboard = (
        "Model | Intelligence | Price | Speed | Latency | Context Window | "
        "Claude Opus 5.6 Max, Default Fallback | 65 | $1.20 | 10 | 2 | 200k | "
        "Claude Opus 5.5 Max, Default Fallback | 60 | $1.20 | 10 | 2 | 200k | "
        "Gemini 4 Neon High | 58 | $0.80 | 12 | 1 | 1m"
    )

    def fake_fetch(url: str) -> str | None:
        if url == model_evidence.LEADERBOARD_URL:
            return leaderboard
        return None

    t1 = datetime(2026, 12, 22, 12, 38, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 22, 12, 51, tzinfo=timezone.utc)

    # First: claude:opus runs 5-5, agy:gemini-4-neon-high runs gemini-4-neon-high
    model_identity.record(db, "claude:opus", "claude-opus-5-5", now=t1)
    model_identity.record(db, "agy:gemini-4-neon-high", "gemini-4-neon-high", now=t1)

    targets_v1 = model_research.research_targets(db)
    assert targets_v1 == {
        "claude-opus-5-5": ["opus"],
        "gemini-4-neon": ["gemini-4-neon-high"],
    }
    doc_v1 = model_evidence.run_program_read(db, fetch=fake_fetch)
    assert doc_v1["status"] == "COMPLETED"
    ev_v1 = model_evidence.current_evidence(db)
    lines_v1 = model_evidence.slug_lines(targets_v1)
    assert model_evidence.index_for(ev_v1, "claude:opus", lines=lines_v1) == 60.0
    assert model_evidence.index_level(ev_v1, "claude:opus", lines=lines_v1) == "line"
    assert model_evidence.index_for(ev_v1, "agy:gemini-4-neon-high", lines=lines_v1) == 58.0
    assert model_evidence.index_level(ev_v1, "agy:gemini-4-neon-high", lines=lines_v1) == "effort"

    # Now: CLI updates, claude:opus answers as claude-opus-5-6
    model_identity.record(db, "claude:opus", "claude-opus-5-6", now=t2)

    targets_v2 = model_research.research_targets(db)
    assert targets_v2 == {
        "claude-opus-5-6": ["opus"],
        "gemini-4-neon": ["gemini-4-neon-high"],
    }
    assert "claude-opus-5-5" not in targets_v2

    doc_v2 = model_evidence.run_program_read(db, fetch=fake_fetch)
    assert doc_v2["status"] == "COMPLETED"
    ev_v2 = model_evidence.current_evidence(db)
    lines_v2 = model_evidence.slug_lines(targets_v2)

    # claude:opus now gets 65 from 5.6 and stops matching 5.5 (even though 5.5 is still in evidence history)
    assert model_evidence.index_for(ev_v2, "claude:opus", lines=lines_v2) == 65.0
    assert model_evidence.index_level(ev_v2, "claude:opus", lines=lines_v2) == "line"
    # agy ref keeps its line and index
    assert model_evidence.index_for(ev_v2, "agy:gemini-4-neon-high", lines=lines_v2) == 58.0
    assert model_evidence.index_level(ev_v2, "agy:gemini-4-neon-high", lines=lines_v2) == "effort"


# --- 4. Alias backend vs non-alias backend in model_check.table_models -----------------------------------------------

def test_the_check_after_an_update_calls_only_the_tables_models(tmp_path: Path) -> None:
    """Which model an alias means is read without a call now (``resolve_aliases``), so no backend is asked for all."""
    db = _db(tmp_path)
    _store_discovery(
        db,
        [
            ModelInfo(ref="vibe:fast", provider_model_id="fast", family="mistral", line="fast"),
            ModelInfo(ref="vibe:smart", provider_model_id="smart", family="mistral", line="smart"),
            ModelInfo(ref="vibe:deep", provider_model_id="deep", family="mistral", line="deep"),
            # Two families, and more than one ref of one of them
            ModelInfo(ref="agy:gemini-4-hydrogen-medium", provider_model_id="gemini-4-hydrogen-medium", family="gemini", line="gemini-4-hydrogen", effort="medium"),
            ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini", line="gemini-4-neon", effort="high"),
            ModelInfo(ref="agy:gpt-6-luna-high", provider_model_id="gpt-6-luna-high", family="gpt", line="gpt-6-luna", effort="high"),
        ],
    )
    # Routing table only uses agy refs and ONE vibe ref (not vibe:smart or vibe:deep)
    _save_table(
        db,
        {
            "ENTRY": ["agy:gemini-4-hydrogen-medium"],
            "STANDARD": ["agy:gemini-4-neon-high", "vibe:fast"],
            "CRITICAL": ["agy:gpt-6-luna-high"],
            "CATASTROPHIC": ["agy:gpt-6-luna-high"],
        },
        families={
            "agy:gemini-4-hydrogen-medium": "gemini",
            "agy:gemini-4-neon-high": "gemini",
            "agy:gpt-6-luna-high": "gpt",
            "vibe:fast": "mistral",
        },
    )

    t1 = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
    # vibe:fast answered with another id than its own name: an alias
    model_identity.record(db, "vibe:fast", "devstral-2", now=t1)
    model_identity.record(db, "agy:gemini-4-hydrogen-medium", "gemini-4-hydrogen-medium", now=t1)
    model_identity.record(db, "agy:gpt-6-luna-high", "gpt-6-luna-high", now=t1)

    assert model_check.table_models(db, "vibe") == ["vibe:fast"]
    # One model per family is enough: the efforts of one family share the CLI and its records.
    assert model_check.table_models(db, "agy") == ["agy:gemini-4-hydrogen-medium", "agy:gpt-6-luna-high"]


# --- 5. Alert model_identity_changed ---------------------------------------------------------------------------------

def test_model_identity_changed_alert_and_i18n(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    t1 = datetime(2026, 12, 22, 12, 38, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 22, 12, 51, tzinfo=timezone.utc)

    model_identity.record(db, "claude:opus", "claude-opus-5-5", now=t1)
    model_identity.record(db, "claude:opus", "claude-opus-5-6", now=t2)

    doc = alerts.collect(db, home, config={}, now=t2 + timedelta(minutes=5), autostart={"checking": True})
    found = [a for a in doc["alerts"] if a["code"] == "model_identity_changed"]
    assert len(found) == 1
    alert = found[0]
    assert alert["severity"] == alerts.INFO
    assert alert["title"] == "claude:opus now runs claude-opus-5-6 (was claude-opus-5-5)"
    assert alert["params"]["ref"] == "claude:opus"
    assert alert["params"]["old_model_id"] == "claude-opus-5-5"
    assert alert["params"]["new_model_id"] == "claude-opus-5-6"

    # After 7 days the alert expires
    old_doc = alerts.collect(db, home, config={}, now=t2 + timedelta(days=8), autostart={"checking": True})
    assert [a for a in old_doc["alerts"] if a["code"] == "model_identity_changed"] == []

    # Check CODES, alerts.js, and en/tr i18n bundles
    assert "model_identity_changed" in alerts.CODES
    ui_dir = Path(alerts.__file__).resolve().parent / "ui"
    alerts_js = (ui_dir / "models" / "alerts.js").read_text(encoding="utf-8")
    assert "model_identity_changed:" in alerts_js
    for lang in ("en", "tr"):
        bundle = json.loads((ui_dir / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))
        assert "alerts.code.modelIdentityChanged.title" in bundle
        assert "alerts.code.modelIdentityChanged.detail" in bundle
        assert "alerts.code.modelIdentityChanged.remedy" in bundle


def test_the_same_line_keeps_the_spelling_the_stored_research_uses() -> None:
    known = {"agy:gemini-3.8-flash-high": "gemini-3.8-flash-high", "claude:opus": "claude-opus-5-6"}
    assert model_identity.published_line("agy:gemini-3.8-flash-high", {"line": "gemini-3.8-flash"}, known) == \
        "gemini-3.8-flash"
    assert model_identity.published_line("claude:opus", {"line": "opus"}, known) == "claude-opus-5-6"
    known["vibe:glm-5-3"] = "zai-glm-5-3"
    assert model_identity.published_line("vibe:glm-5-3", {"line": "glm-5-3"}, known) == "glm-5-3"


# --- 6. A counted failure attests the model too (models-a-2) ----------------------------------------------------------

def _failed_claude_result(model_id: str) -> DispatchResult:
    """A failed claude run as the backend answers it: the stream named the model, and the run failed afterwards."""
    return DispatchResult(
        status=DispatchStatus.FAILED,
        requested_model="claude:opus",
        observed_model=model_id,
        observed_family="claude",
        observed_line="opus",
        attestation=AttestationLevel.CLI_STREAM,
        error_message="claude exited with 1 and printed no result event",
    )


def _record_failure(db: Path, model_id: str, at: datetime) -> None:
    """The dispatch row of one counted failure, under the id the stream attested."""
    with connect(db) as conn:
        dispatch_id = record_model_dispatch(
            conn,
            task_type="PRIMARY_AUDIT",
            task_risk="NORMAL",
            requested_model="claude:opus",
            observed_model=model_id,
            dispatch_status="FAILED",
            budget_kind="audit",
        )
        conn.execute(
            "UPDATE model_dispatches SET created_at=?, attestation_level=? WHERE dispatch_id=?",
            (at.isoformat(), AttestationLevel.CLI_STREAM.value, dispatch_id),
        )
        conn.commit()


def test_three_attested_failures_are_recorded_under_their_id_and_demote_the_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-a-2: a failure lands under the id it answered with, and ``report_broken_candidate`` finds it there.

    ``claude`` attests the model of a failed run as well as of a successful one; recording it only for successes left
    three failures of ``claude-opus-5-6`` under the ref's old identity, where no reader looked.
    """
    from agi_maestro import model_ops, model_outcomes

    db = _db(tmp_path)
    # claude:opus is not the last candidate of its tiers, so the demotion has somewhere to put it.
    _save_table(
        db,
        {"ENTRY": ["agy:gemini-4-neon-high"],
         "STANDARD": ["agy:gemini-4-neon-high"],
         "CRITICAL": ["claude:opus", "agy:gemini-4-neon-high"],
         "CATASTROPHIC": ["claude:opus", "agy:gemini-4-neon-high"]},
        families={"agy:gemini-4-neon-high": "gemini", "claude:opus": "claude"},
    )
    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    for index in range(3):
        model_identity.record_from_result(
            db, "claude:opus", _failed_claude_result("claude-opus-5-6"), dispatch_status="FAILED",
            now=base + timedelta(minutes=index),
        )
        _record_failure(db, "claude-opus-5-6", base + timedelta(minutes=index))

    assert model_identity.current(db)["claude:opus"] == "claude-opus-5-6"

    proposals: list[Path] = []
    monkeypatch.setattr(model_ops, "propose_document",
                        lambda path: proposals.append(path) or {"status": "PROPOSAL", "version_id": "RT-2"})
    summary = model_outcomes.report_broken_candidate(db, "claude:opus")

    assert summary is not None
    assert "claude-opus-5-6" in summary["keys"]
    assert summary["proposal_status"] == "PROPOSAL"
    assert proposals == [db]


def test_a_substitution_and_an_unattested_failure_name_no_model(tmp_path: Path) -> None:
    """The other half: a substitution and an unattested run say nothing about the model that answered."""
    db = _db(tmp_path)
    substituted = DispatchResult(
        status=DispatchStatus.MODEL_SUBSTITUTED,
        requested_model="claude:opus",
        observed_model="claude-haiku-4",
        attestation=AttestationLevel.CLI_STREAM,
    )
    unattested = DispatchResult(
        status=DispatchStatus.FAILED,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        attestation=AttestationLevel.REQUESTED_ONLY,
    )
    assert model_identity.record_from_result(db, "claude:opus", substituted) is None
    assert model_identity.record_from_result(db, "claude:opus", unattested) is None
    assert model_identity.current(db) == {}
