"""A model the provider withdraws is noticed by the program itself (ADR 0011 §2, §8).

Fresh discovery (the preflight refresh and the weekly run's first step), the ``NOT_OFFERED`` eligibility state with
its 30-day retention, the ``MODEL_UNAVAILABLE`` dispatch status with fallback, the routing table that follows the
withdrawal, and the notice the owner reads in chat. Fakes only: ``conftest`` sets ``AGI_MAESTRO_SKIP_BACKENDS=1``, so
every backend here is injected and no CLI runs; the gate measurements are injected through
``model_routing_proposals._measurements`` (the seam the engine reads).
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli  # noqa: E402
from agi_maestro import discovery  # noqa: E402
from agi_maestro import eligibility  # noqa: E402
from agi_maestro import dispatch_bridge  # noqa: E402
from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro import model_routing_proposals as rp  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_withdrawal  # noqa: E402
from agi_maestro import weekly_scheduler  # noqa: E402
from agi_maestro.backends.agy import AgyBackend  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    Discovery,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.discovery import DiscoverySettings, DiscoveryConfigError  # noqa: E402
from agi_maestro.model_catalog import routing_table_health  # noqa: E402
from agi_maestro.model_notices import recent_notices  # noqa: E402
from agi_maestro.model_registry import get_active_routing_table  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    FakeBackend,
    add_routing_table,
    add_snapshot,
    make_result,
    vibe_backend,
)
from test_backend_agy import FakeAdapter, _agy_result, _request  # noqa: E402
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_structured_delivery import FINDING  # noqa: E402

VIBE_GLM = "vibe:glm-5-3"                       # vibe, family glm, line glm-5-3
AGY_WITHDRAWN = "agy:gemini-4-hydrogen-high"    # agy, family gemini, line gemini-4-hydrogen
AGY_NEON = "agy:gemini-4-neon-high"             # agy, family gemini, line gemini-4-neon
AGY_ARGON = "agy:gemini-4-argon-high"           # agy, family gemini, line gemini-4-argon
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


# --- helpers -----------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "auditor.db"
    initialize(path)
    return path


def _info(ref: str, family: str, line: str) -> ModelInfo:
    return ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line)


def _save(db: Path, *, taken_at: str, models: list[ModelInfo], rows: list[EligibilityRow],
          backends: tuple[str, ...] = ("agy", "vibe")) -> None:
    discovery.save_snapshot(db, discovery.Snapshot(
        taken_at=taken_at,
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend=backend, installed=True, logged_in=True) for backend in backends],
        models=list(models),
        eligibility=list(rows),
    ))


def _active(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.ACTIVE, reason=None, detail="")


def _not_offered(ref: str, last_seen: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_OFFERED,
                          detail=eligibility.not_offered_detail(last_seen))


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _events(db: Path, event_type: str) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(
            "SELECT event_type, details FROM audit_events WHERE event_type=? ORDER BY event_id", (event_type,))]


def _notices(db: Path, kind: str) -> list[dict[str, Any]]:
    return [notice for notice in recent_notices(db, mark_delivered=False) if notice["kind"] == kind]


class ListingBackend(FakeBackend):
    """A fake backend whose listing is scripted: discovery sees exactly what it offers."""

    def __init__(self, name: str, models: list[ModelInfo]) -> None:
        super().__init__(name)
        self._listing = list(models)

    def list_models(self) -> list[ModelInfo]:
        return list(self._listing)


def _gate(find: float, verify: float, tokens: int) -> dict[str, Any]:
    return {"complete": True, "find_accuracy": find, "verify_accuracy": verify,
            "tokens_per_call": tokens, "latency_per_call": 10.0}


def _probe(db: Path, ref: str) -> None:
    backend, _, slug = ref.partition(":")
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _published(db: Path, index: dict[str, float]) -> None:
    scores = [{"model_line": reg.model_line(ref.partition(":")[2]),
               "effort": reg.model_effort(ref.partition(":")[2]) or "unspecified",
               "benchmark": "aa_index", "value": value, "reported_by": "independent"}
              for ref, value in index.items()]
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO model_evidence_reports(report_id, backend, researcher_model, target_lines_json, status, "
            "scores_json, rejected_json, web_tool_calls, issues_json, created_at) "
            "VALUES(?, 'agy', 'gemini-4-neon-high', '{}', 'COMPLETED', ?, '[]', 3, '[]', 't')",
            (f"E-{uuid.uuid4().hex[:8]}", json.dumps(scores)),
        )
        conn.commit()


# The audit scenario: the withdrawn agy model still heads STANDARD in the table and is still ACTIVE in the stored
# snapshot (the provider withdrew it after the snapshot was taken); a glm verifier answers after the fallback.
WITHDRAWN_TABLE = {
    "ENTRY": [AGY_NEON],
    "STANDARD": [AGY_WITHDRAWN, VIBE_GLM],
    "CRITICAL": [VIBE_GLM, AGY_ARGON],
    "CATASTROPHIC": [VIBE_GLM, AGY_ARGON],
}
SNAPSHOT_MODELS = [
    _info(AGY_WITHDRAWN, "gemini", "gemini-4-hydrogen"),
    _info(AGY_NEON, "gemini", "gemini-4-neon"),
    _info(AGY_ARGON, "gemini", "gemini-4-argon"),
    _info(VIBE_GLM, "glm", "glm-5-3"),
]
AFTER_WITHDRAWAL_MODELS = [model for model in SNAPSHOT_MODELS if model.ref != AGY_WITHDRAWN]
GATES = {
    "gemini-4-neon-high": _gate(0.97, 0.90, 22000),
    "gemini-4-argon-high": _gate(0.96, 0.958, 31000),
    "vibe:glm-5-3": _gate(0.90, 0.92, 12000),
}
PUBLISHED = {AGY_NEON: 62.0, AGY_ARGON: 60.0}


def _cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db_path


def _withdrawn_agy_backend() -> AgyBackend:
    """agy answering exactly what the CLI answers when the provider withdrew the model (verified 2026-11-28)."""
    return AgyBackend(adapter=FakeAdapter(result=_agy_result(
        status="INVALID_MODEL", ok=False, error_code="UNAPPROVED_MODEL",
        error_message=(f'invalid model selection (--model "gemini-4-hydrogen-high" --effort ""): '
                       f"model gemini-4-hydrogen-high is not recognized as a known model or custom model "
                       f"in settings\nAvailable models:\n  ..."),
    )))


def _prepared_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A database whose evidence lets a fresh v2 proposal pass every auto-approval gate.

    The stored snapshot still lists the withdrawn model as ACTIVE (the dispatch reaches it and the backend refuses
    it); the withdrawal reaction's own discovery refresh then stores a snapshot without it.
    """
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    # Taken two hours ago: fresh for the preflight, so the stored snapshot is the one the dispatch walks.
    _save(db_path, taken_at=_iso(datetime.now(timezone.utc) - timedelta(hours=2)), models=SNAPSHOT_MODELS,
          rows=[_active(model.ref) for model in SNAPSHOT_MODELS])
    for ref in (AGY_NEON, AGY_ARGON, VIBE_GLM):
        _probe(db_path, ref)
    _published(db_path, PUBLISHED)
    monkeypatch.setattr(rp, "_measurements", lambda _db: GATES)

    def refreshed_without_withdrawn(db: Path, *args: Any, **kwargs: Any) -> discovery.Snapshot:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        _save(Path(db), taken_at=_iso(datetime.now(timezone.utc)), models=AFTER_WITHDRAWAL_MODELS,
              rows=[_active(model.ref) for model in AFTER_WITHDRAWAL_MODELS]
              + [_not_offered(AGY_WITHDRAWN, today)])
        return discovery.latest_snapshot(Path(db))

    monkeypatch.setattr(model_withdrawal, "take_snapshot", refreshed_without_withdrawn)
    return db_path


# --- the preflight refreshes a stale snapshot ---------------------------------------------------------

def test_a_stale_snapshot_is_refreshed_by_the_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    add_snapshot(db_path, [(AGY_NEON, "gemini", "gemini-4-neon")])  # taken 2026-11-27: older than 24 hours
    fresh = discovery.Snapshot(
        taken_at=_iso(NOW), host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend="agy", installed=True, logged_in=True)],
        models=[_info(AGY_NEON, "gemini", "gemini-4-neon")],
        eligibility=[_active(AGY_NEON)],
    )
    calls: list[Any] = []

    def fake_take(*args: Any, **kwargs: Any) -> discovery.Snapshot:
        calls.append(args)
        return fresh

    monkeypatch.setattr(dispatch_bridge, "take_snapshot", fake_take)
    snapshot, table = dispatch_bridge.require_dispatcher(db_path)

    assert calls, "the preflight must take a new snapshot when the stored one is stale"
    assert snapshot is fresh and table is not None


def test_a_fresh_snapshot_is_not_refreshed_by_the_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    taken = _iso(datetime.now(timezone.utc))  # just taken: younger than the maximum age
    _save(db_path, taken_at=taken, models=[_info(AGY_NEON, "gemini", "gemini-4-neon")],
          rows=[_active(AGY_NEON)], backends=("agy",))
    calls: list[Any] = []
    monkeypatch.setattr(dispatch_bridge, "take_snapshot", lambda *a, **k: calls.append(a))
    snapshot, _table = dispatch_bridge.require_dispatcher(db_path)

    assert calls == []
    assert snapshot.taken_at == taken


def test_a_failing_refresh_keeps_the_old_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    add_snapshot(db_path, [(AGY_NEON, "gemini", "gemini-4-neon")])

    def boom(*args: Any, **kwargs: Any) -> discovery.Snapshot:
        raise RuntimeError("collection failed")

    monkeypatch.setattr(dispatch_bridge, "take_snapshot", boom)
    snapshot, _table = dispatch_bridge.require_dispatcher(db_path)

    # The step still runs, on the old snapshot, and the failure is a recorded warning, never a blocker.
    assert snapshot.taken_at == "2026-11-27T00:00:00.000000Z"
    assert _events(db_path, "DISCOVERY_REFRESH_FAILED")


def test_the_discovery_settings_validate_like_the_policy_table() -> None:
    assert DiscoverySettings.from_config({}) == DiscoverySettings()
    assert DiscoverySettings.from_config({"discovery": {"max_age_hours": 48}}).max_age_hours == 48.0
    with pytest.raises(DiscoveryConfigError, match="Unknown \\[discovery\\] keys"):
        DiscoverySettings.from_config({"discovery": {"max_age_h": 48}})
    with pytest.raises(DiscoveryConfigError, match="positive number"):
        DiscoverySettings.from_config({"discovery": {"max_age_hours": 0}})


# --- the weekly run takes a snapshot first -----------------------------------------------------------

def test_run_weekly_takes_a_discovery_snapshot_first(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    app_home = tmp_path / "home"
    app_home.mkdir()
    commands: list[list[str]] = []

    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    summary = weekly_scheduler.run_weekly(app_home, db_path, runner=runner)

    assert summary["steps"][0]["step"] == "discovery" and summary["steps"][0]["exit_code"] == 0
    assert commands[0][3:] == ["agents", "--refresh"], "discovery runs before the models sync"
    assert commands[1][3:] == ["models", "sync", "--probe", "--research-new", "--evidence", "--measure", "--propose"]
    assert [step["step"] for step in summary["steps"]][1] == "models-sync"


# --- a withdrawn model gets a state ------------------------------------------------------------------

def test_a_model_missing_from_the_new_listing_becomes_not_offered() -> None:
    previous = eligibility.PreviousListing(
        taken_at=_iso(NOW - timedelta(days=1)),
        models=(_info(VIBE_GLM, "glm", "glm-5-3"),),
        last_seen={VIBE_GLM: "2026-11-28"},
    )
    rows = eligibility.evaluate([Discovery(backend="vibe", installed=True, logged_in=True)], [],
                                previous=previous, now=NOW)

    row = next(row for row in rows if row.ref == VIBE_GLM)
    assert row.state is Eligibility.EXCLUDED and row.reason is EligibilityReason.NOT_OFFERED
    assert "last seen 2026-11-28" in row.detail
    # The detail carries the date, so the next snapshot ages the row without seeing the model again.
    assert eligibility.last_seen_from_detail(row.detail) == "2026-11-28"


def test_a_not_offered_row_is_dropped_after_30_days() -> None:
    previous = eligibility.PreviousListing(
        taken_at=_iso(NOW - timedelta(days=31)), models=(), last_seen={VIBE_GLM: "2026-10-28"})
    rows = eligibility.evaluate([Discovery(backend="vibe", installed=True, logged_in=True)], [],
                                previous=previous, now=NOW)
    assert all(row.ref != VIBE_GLM for row in rows)

    # One day short of the retention the row is still there.
    previous = eligibility.PreviousListing(
        taken_at=_iso(NOW - timedelta(days=29)), models=(), last_seen={VIBE_GLM: "2026-10-30"})
    rows = eligibility.evaluate([Discovery(backend="vibe", installed=True, logged_in=True)], [],
                                previous=previous, now=NOW)
    assert any(row.ref == VIBE_GLM and row.reason is EligibilityReason.NOT_OFFERED for row in rows)


def test_a_returning_model_is_evaluated_normally_again() -> None:
    previous = eligibility.PreviousListing(taken_at=_iso(NOW - timedelta(days=1)), models=(),
                                           last_seen={VIBE_GLM: "2026-11-28"})
    rows = eligibility.evaluate(
        [Discovery(backend="vibe", installed=True, logged_in=True)],
        [_info(VIBE_GLM, "glm", "glm-5-3")],
        previous=previous, now=NOW,
    )
    row = next(row for row in rows if row.ref == VIBE_GLM)
    # It is evaluated normally again: ACTIVE, measured or not (ADR 0024 §4), never a withdrawn row.
    assert row.state is Eligibility.ACTIVE and row.reason is None
    assert all(row.reason is not EligibilityReason.NOT_OFFERED for row in rows)


def test_a_backend_that_is_gone_does_not_withdraw_its_models() -> None:
    previous = eligibility.PreviousListing(taken_at=_iso(NOW - timedelta(days=1)), models=(),
                                           last_seen={VIBE_GLM: "2026-11-28"})
    rows = eligibility.evaluate([Discovery(backend="vibe", installed=True, logged_in=False)], [],
                                previous=previous, now=NOW)
    assert all(row.ref != VIBE_GLM for row in rows)


def test_collect_keeps_a_withdrawn_model_and_ages_it_across_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(discovery, "host_facts",
                        lambda *a, **k: discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1))
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    _save(db_path, taken_at=_iso(yesterday), models=[_info(VIBE_GLM, "glm", "glm-5-3")],
          rows=[_active(VIBE_GLM)], backends=("vibe",))
    withdrawn = ListingBackend("vibe", [])  # the listing no longer offers the model

    first = discovery.collect([withdrawn], db_path=db_path)
    row = next(row for row in first.eligibility if row.ref == VIBE_GLM)
    assert row.reason is EligibilityReason.NOT_OFFERED
    discovery.save_snapshot(db_path, first)

    # The next collection still sees the withdrawal: the stored detail carries the date the model was last seen.
    second = discovery.collect([withdrawn], db_path=db_path)
    assert any(row.ref == VIBE_GLM and row.reason is EligibilityReason.NOT_OFFERED for row in second.eligibility)

    # A model that returns is evaluated normally again (nothing measured yet, so UNMEASURED).
    back = ListingBackend("vibe", [_info(VIBE_GLM, "glm", "glm-5-3")])
    discovery.save_snapshot(db_path, discovery.collect([back], db_path=db_path))
    third = discovery.collect([back], db_path=db_path)
    row = next(row for row in third.eligibility if row.ref == VIBE_GLM)
    assert row.reason is not EligibilityReason.NOT_OFFERED


# --- the withdrawn model never fails a run -----------------------------------------------------------

def test_agy_unknown_model_answer_maps_to_model_unavailable() -> None:
    res = _withdrawn_agy_backend().dispatch(_request())
    assert res.status is DispatchStatus.MODEL_UNAVAILABLE
    assert res.status.falls_back is True
    # A plain INVALID_MODEL answer (an approval refusal, not a withdrawal) still does not fall back.
    denied = AgyBackend(adapter=FakeAdapter(result=_agy_result(
        status="INVALID_MODEL", ok=False, error_code="UNAPPROVED_MODEL", error_message="model not allowed",
    ))).dispatch(_request())
    assert denied.status is DispatchStatus.POLICY_DENIED and denied.status.falls_back is False


def test_the_dispatcher_falls_back_and_the_audit_pass_succeeds(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _prepared_audit(tmp_path, monkeypatch)
    agy = _withdrawn_agy_backend()
    vibe = vibe_backend([make_result(VIBE_GLM, family="glm", line="glm-5-3", payload={"findings": [FINDING]})])

    out = cli.dispatch("p2", backends={"agy": agy, "vibe": vibe})

    assert out is not None and out["candidate_count"] == 1, out
    assert [request.model_ref for request in vibe.requests] == [VIBE_GLM]
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT requested_model, dispatch_status FROM model_dispatches ORDER BY rowid").fetchall()
        run = conn.execute(
            "SELECT primary_model, status FROM audit_runs WHERE run_id != 'RUN-OLD'").fetchone()
    assert [(row["requested_model"], row["dispatch_status"]) for row in rows] == [
        (AGY_WITHDRAWN, "MODEL_UNAVAILABLE"), (VIBE_GLM, "OK")]
    assert run is not None and run["primary_model"] == VIBE_GLM
    assert run["status"] != "FAILED"


# --- the table follows --------------------------------------------------------------------------------

def test_the_table_follows_and_auto_approval_activates_the_proposal(tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _prepared_audit(tmp_path, monkeypatch)
    rp.set_auto_approve(db_path, True, decided_by="tester")
    vibe = vibe_backend([make_result(VIBE_GLM, family="glm", line="glm-5-3", payload={"findings": [FINDING]})])

    out = cli.dispatch("p2", backends={"agy": _withdrawn_agy_backend(), "vibe": vibe})

    assert out is not None, "the audit finishes although the withdrawn model failed"
    active = get_active_routing_table(db_path=db_path)
    assert active.version != "RT-test-v2" and active.approved_by == rp.AUTO_APPROVER
    candidates = [ref for refs in active.assignments.values() for ref in refs]
    assert AGY_WITHDRAWN not in candidates, "the new table no longer ranks the withdrawn model"
    notices = _notices(db_path, model_withdrawal.WITHDRAWN_NOTICE_KIND)
    assert len(notices) == 1 and notices[0]["models"] == [AGY_WITHDRAWN]
    assert notices[0]["table"]["auto_approval"] == "APPROVED"


def test_with_auto_approval_off_the_proposal_waits_and_the_run_still_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _prepared_audit(tmp_path, monkeypatch)
    rp.set_auto_approve(db_path, False, decided_by="tester")
    vibe = vibe_backend([make_result(VIBE_GLM, family="glm", line="glm-5-3", payload={"findings": [FINDING]})])

    out = cli.dispatch("p2", backends={"agy": _withdrawn_agy_backend(), "vibe": vibe})

    assert out is not None, "the audit finishes on the remaining candidates"
    assert get_active_routing_table(db_path=db_path).version == "RT-test-v2"
    pending = rp.pending_proposal(db_path)
    assert pending and AGY_WITHDRAWN not in [ref for refs in pending["assignments"].values() for ref in refs]
    notices = _notices(db_path, model_withdrawal.WITHDRAWN_NOTICE_KIND)
    assert len(notices) == 1 and notices[0]["table"]["proposal_status"] == "PROPOSAL"
    assert notices[0]["table"]["version_id"] == pending["version_id"]


def test_the_reaction_runs_once_per_run_not_once_per_failed_call(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    first = model_withdrawal.handle_withdrawn_models(db_path, [AGY_WITHDRAWN, AGY_WITHDRAWN])
    second = model_withdrawal.handle_withdrawn_models(db_path, [AGY_WITHDRAWN])
    assert first is not None and first["models"] == [AGY_WITHDRAWN]
    assert second is None, "the same run reacts once, however often a dispatch reports the withdrawal"
    assert len(_notices(db_path, model_withdrawal.WITHDRAWN_NOTICE_KIND)) == 1


def test_the_preflight_follows_the_table_when_a_fresh_snapshot_shows_the_withdrawal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _db(tmp_path)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    _save(db_path, taken_at=_iso(NOW - timedelta(days=3)), models=[_info(AGY_NEON, "gemini", "gemini-4-neon")],
          rows=[_active(AGY_NEON)], backends=("agy",))  # stale: the preflight refreshes
    fresh = discovery.Snapshot(
        taken_at=_iso(NOW), host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend="agy", installed=True, logged_in=True)],
        models=[_info(AGY_NEON, "gemini", "gemini-4-neon")],
        eligibility=[_active(AGY_NEON), _not_offered(AGY_WITHDRAWN, "2026-11-27")],
    )
    monkeypatch.setattr(dispatch_bridge, "take_snapshot", lambda *args, **kwargs: fresh)

    snapshot, table = dispatch_bridge.require_dispatcher(db_path)

    assert snapshot is fresh and table is not None
    notices = _notices(db_path, model_withdrawal.WITHDRAWN_NOTICE_KIND)
    assert len(notices) == 1 and notices[0]["models"] == [AGY_WITHDRAWN]


# --- the table health --------------------------------------------------------------------------------

def test_routing_table_health_lists_a_not_offered_candidate_of_any_backend_as_missing(
    tmp_path: Path,
) -> None:
    db_path = _db(tmp_path)
    add_routing_table(db_path, WITHDRAWN_TABLE)
    _save(db_path, taken_at=_iso(NOW), models=[_info(AGY_NEON, "gemini", "gemini-4-neon")],
          rows=[_active(AGY_NEON), _not_offered(VIBE_GLM, "2026-11-28")], backends=("agy", "vibe"))

    health = routing_table_health(db_path)

    assert health["status"] == "STALE"
    assert VIBE_GLM in health["missing_models"]


def test_the_reaction_is_once_per_withdrawal_not_once_per_process(tmp_path, monkeypatch):
    # Another withdrawn model, or the same one after the window, is handled again: a long-lived process (the
    # phase 6 (the Engine) service) must keep reacting.
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr(model_withdrawal, "_refresh", lambda *_a, **_k: False)
    assert model_withdrawal.handle_withdrawn_models(db_path, ["agy:a-1"]) is not None
    assert model_withdrawal.handle_withdrawn_models(db_path, ["agy:a-1"]) is None
    assert model_withdrawal.handle_withdrawn_models(db_path, ["agy:b-1"]) is not None
    monkeypatch.setattr(model_withdrawal, "HANDLE_WINDOW_SECONDS", 0)
    assert model_withdrawal.handle_withdrawn_models(db_path, ["agy:a-1"]) is not None
    assert model_withdrawal.handle_withdrawn_models(db_path, []) is None
