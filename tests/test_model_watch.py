"""ADR 0016 §2, part 1: the six-hourly check reads the backends' model lists too.

The owner removed ``qwen4-35b-a3b-uncensored-iq3_s`` from ollama and added
``muse-glimmer-1.5-30b-uncensored:iq2-xxs-rl`` on 2026-12-21; ``agimaestro agents`` still listed the old model as
ACTIVE, because the model lists only refreshed on the weekly ``model_sync``, on ``agents --refresh`` or on ``setup``.
The check now reads each installed backend's list with the existing ``Backend.list_models()`` and compares it with the
latest discovery snapshot:

- no difference: nothing happens, and only the moment of the read is recorded;
- added/removed: a fresh snapshot from the latest one's facts, the ``MODELS_CHANGED`` event, and the record the
  ``models_changed`` alert reads;
- a removed model the ACTIVE routing table names: the normal proposal, activated at once when auto-approval is on, and
  a proposal that waits (named as such in the alert) when it is off.

Every backend, every proposal and every clock here is a fake or a throw-away database: no test starts an agent CLI,
the Engine, Docker or the network.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import alerts, discovery, model_probes, model_registry  # noqa: E402
from agi_maestro import model_routing_proposals as proposals  # noqa: E402
from agi_maestro import model_watch  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    Discovery,
    EligibilityReason,
    ModelInfo,
    canonical_line,
)
from agi_maestro.db import connect, initialize  # noqa: E402

NOW = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
SNAPSHOT_AT = "2026-12-14T00:00:00.000000Z"
KEPT = "ollama:qwen4-35b-a3b-uncensored-iq3-s"
ADDED = "ollama:muse-glimmer-1.5-30b-uncensored-iq2-xxs-rl"
# vibe 3.2.7: the built-in alias of a model the owner configured, and the owner's own alias of the very same model.
VIBE_BUILTIN = "vibe:deepseek-v4-1-flash-1017"
VIBE_ALIAS = "vibe:deepseek-v4-flash"


# --- fakes and helpers -----------------------------------------------------------------------------------------------

class Listing:
    """A backend whose model list is what the test says, and which records every read."""

    def __init__(self, name: str, refs: list[str], *, family: str = "qwen", error: BaseException | None = None,
                 delay: float = 0.0, entries: list[ModelInfo] | None = None) -> None:
        self.name = name
        self.refs = list(refs)
        self.family = family
        self.error = error
        self.delay = delay
        self.entries = list(entries) if entries is not None else None
        self.calls = 0

    def list_models(self) -> list[ModelInfo]:
        self.calls += 1
        if self.delay:
            time.sleep(self.delay)
        if self.error is not None:
            raise self.error
        if self.entries is not None:
            return list(self.entries)
        return [_model(ref, self.family) for ref in self.refs]


def _model(ref: str, family: str = "qwen") -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug))


def _vibe_model(ref: str, provider_model_id: str, effort: str | None = None,
                family: str = "deepseek") -> ModelInfo:
    """A vibe model: the ref is the alias, the provider id is what vibe resolves it to, the effort its thinking."""
    return ModelInfo(ref=ref, provider_model_id=provider_model_id, family=family,
                     line=canonical_line(provider_model_id), effort=effort)


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _snapshot(db: Path, models: list[ModelInfo], *, versions: dict[str, str | None] | None = None,
              backends: list[str] | None = None, taken_at: str = SNAPSHOT_AT) -> None:
    """A discovery snapshot that names the installed backends and the models each one lists."""
    names = backends if backends is not None else sorted({model.backend for model in models}) or ["ollama"]
    reported = versions if versions is not None else {name: "0.9" for name in names}
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at=taken_at,
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            discoveries=[Discovery(backend=name, installed=True, logged_in=True, version=reported.get(name))
                         for name in names],
            models=list(models),
        ),
    )


def _probe(db: Path, ref: str) -> None:
    """A PASSED probe on the current suite, so the model is a measured (ACTIVE) candidate."""
    backend, _, slug = ref.partition(":")
    metrics = {"suite_sha256": model_probes.suite_sha256(), "latency_seconds": 5.0, "total_tokens": 800,
               "score": 1.0}
    model_probes._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": model_probes.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None,
        "attestation_status": "RUNTIME_ATTESTED", "error": None, "started_at": "t", "finished_at": "t",
    })


def _active_table(db: Path, assignments: dict[str, list[str]], *,
                  families: dict[str, str] | None = None, version: str = "RT-old") -> None:
    """An ACTIVE table as an approval stores one: the assignments, and the families its evidence recorded.

    ``families`` matters: an ollama table without them fails the hard policy on load (its slug says nothing about the
    family), and every test here uses ollama models.
    """
    evidence = {"engine": "v2", "candidates": {ref: {"family": family}
                                               for ref, family in (families or {}).items()}}
    with connect(db) as conn:
        conn.execute("DELETE FROM routing_table_versions")
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by)
               VALUES(?, ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (version, model_registry.current_host_app(), json.dumps(assignments), json.dumps(evidence)),
        )
        conn.commit()


def _changes(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM model_list_changes ORDER BY rowid").fetchall()]


def _rows(db: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


# --- reading the lists -----------------------------------------------------------------------------------------------

def test_every_installed_backend_is_read_once(tmp_path: Path) -> None:
    db = _db(tmp_path)
    ollama = Listing("ollama", [KEPT])
    vibe = Listing("vibe", ["vibe:glm-5-3"], family="glm")

    document = model_watch.read_model_lists(db, backends=[ollama, vibe], now=NOW)

    assert document["at"] == NOW.isoformat()
    assert document["models"] == {"ollama": [KEPT], "vibe": ["vibe:glm-5-3"]}
    assert [entry["count"] for entry in document["backends"]] == [1, 1]
    assert document["errors"] == []
    assert (ollama.calls, vibe.calls) == (1, 1)


def test_a_backend_that_cannot_be_read_is_named_and_contributes_no_list(tmp_path: Path) -> None:
    db = _db(tmp_path)
    exploded = Listing("ollama", [], error=RuntimeError("the server is down"))

    document = model_watch.read_model_lists(db, backends=[exploded], now=NOW)

    assert document["models"] == {}
    assert "the server is down" in document["errors"][0]
    assert document["backends"][0]["error"]


def test_a_backend_that_answers_no_models_is_named_not_read_as_a_removal(tmp_path: Path) -> None:
    """Every ``list_models`` writes ``[]`` when its CLI cannot be read: that is a failed listing, not a purge."""
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT)])

    document = model_watch.read_model_lists(db, backends=[Listing("ollama", [])], now=NOW)

    assert document["models"] == {}
    assert document["errors"] == ["ollama: " + model_watch.NO_MODELS_READ]
    assert document["backends"][0]["error"] == model_watch.NO_MODELS_READ


def test_a_reader_that_hangs_is_abandoned_at_its_deadline(tmp_path: Path) -> None:
    db = _db(tmp_path)
    slow = Listing("ollama", [KEPT], delay=0.3)

    document = model_watch.read_model_lists(db, backends=[slow], timeout_seconds=0.05, now=NOW)

    assert document["models"] == {}
    assert "timed out" in document["errors"][0]


def test_no_installed_backend_is_a_skip_with_its_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = model_watch.read_model_lists(db, now=NOW)

    assert document["reason"] == model_watch.NO_INSTALLED_BACKEND


# --- the difference --------------------------------------------------------------------------------------------------

def test_no_difference_changes_nothing_and_only_records_the_read(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT)])
    events: list[tuple[str, dict[str, Any]]] = []
    proposed: list[Path] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [KEPT])], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
        propose=lambda path: proposed.append(path) or pytest.fail("no model was removed"),
    )

    assert document["changed"] == []
    assert document["errors"] == []
    assert events == []
    assert proposed == []
    # The snapshot is untouched: a check that found nothing new never replaces it.
    assert discovery.latest_snapshot(db).taken_at == SNAPSHOT_AT
    assert _changes(db) == []
    # The moment of the read is recorded all the same: "the last model-list check".
    assert model_watch.model_state(db)["ollama"]["models_checked_at"] == NOW.isoformat()
    assert model_watch.model_state(db)["ollama"]["models_changed_at"] is None


def test_added_and_removed_models_store_a_snapshot_log_the_event_and_record_the_change(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT), _model("ollama:other-model")])
    events: list[tuple[str, dict[str, Any]]] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [_model("ollama:other-model").ref, ADDED])], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
    )

    change = document["changed"][0]
    assert change["backend"] == "ollama"
    assert change["added"] == [ADDED]
    assert change["removed"] == [KEPT]
    assert change["action"] == model_watch.ACTION_NO_TABLE_CHANGE
    # The Engine log carries the event the owner asked for.
    assert events == [("MODELS_CHANGED", {"backend": "ollama", "added": [ADDED], "removed": [KEPT]})]
    # A new snapshot from the latest one's own facts, with the list the backend answers now.
    latest = discovery.latest_snapshot(db)
    assert latest.taken_at.startswith("2026-12-21T09:00:00")
    assert sorted(model.ref for model in latest.models) == sorted(["ollama:other-model", ADDED])
    # The removed model does not silently disappear: it keeps a NOT_OFFERED row.
    withdrawn = {row.ref: row for row in latest.eligibility if row.reason is not None}
    assert withdrawn[KEPT].reason.value == "NOT_OFFERED"
    # And the change is recorded, which is what the alert reads.
    stored = _changes(db)
    assert len(stored) == 1
    assert json.loads(stored[0]["removed_json"]) == [KEPT]
    assert stored[0]["noticed_at"] == NOW.isoformat()
    assert model_watch.model_state(db)["ollama"]["models_changed_at"] == NOW.isoformat()


def test_the_same_list_twice_is_one_change(tmp_path: Path) -> None:
    """The check runs every six hours: a list it has already recorded must not record itself again."""
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT)])
    listing = Listing("ollama", [ADDED])

    first = model_watch.check_model_lists(db, backends=[listing], now=NOW)
    second = model_watch.check_model_lists(db, backends=[listing], now=NOW + timedelta(hours=6))

    assert len(first["changed"]) == 1
    assert second["changed"] == []
    assert len(_changes(db)) == 1
    assert model_watch.model_state(db)["ollama"]["models_checked_at"] == (NOW + timedelta(hours=6)).isoformat()


def test_a_backend_that_answers_nothing_is_no_change_at_all(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT)])
    events: list[str] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [])], now=NOW, log=lambda event, **fields: events.append(event)
    )

    assert document["changed"] == []
    assert events == []
    assert _changes(db) == []
    assert discovery.latest_snapshot(db).taken_at == SNAPSHOT_AT
    assert model_watch.NO_MODELS_READ in document["errors"][0]


def test_a_ref_that_was_only_an_alias_of_a_model_still_offered_is_not_a_removal(tmp_path: Path) -> None:
    """vibe's built-in alias of a model the owner configured goes; the model stays under the owner's alias.

    Reporting it as removed would announce a withdrawal for a model that is still offered, propose a new routing table
    for nothing, and send the owner to measure a model that is already measured. The snapshot follows the listing
    silently, so the ref that went leaves no phantom row either.
    """
    db = _db(tmp_path)
    builtin = _vibe_model(VIBE_BUILTIN, "deepseek-v4-1-flash-1017", "high")
    alias = _vibe_model(VIBE_ALIAS, "deepseek-v4-1-flash-1017", "high")
    _snapshot(db, [builtin, alias])
    _active_table(db, {"ENTRY": [VIBE_BUILTIN], "STANDARD": [VIBE_BUILTIN], "CRITICAL": [VIBE_ALIAS],
                       "CATASTROPHIC": [VIBE_ALIAS]},
                  families={VIBE_BUILTIN: "deepseek", VIBE_ALIAS: "deepseek"})
    assert model_registry.load_active_routing_table(db_path=db) is not None
    events: list[tuple[str, dict[str, Any]]] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("vibe", [], entries=[alias])], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
        propose=lambda path: pytest.fail("the model is still offered: nothing to propose"),
    )

    assert document["changed"] == []
    assert document["merged"] == {"vibe": [VIBE_BUILTIN]}
    assert events == []
    assert _changes(db) == []
    latest = discovery.latest_snapshot(db)
    assert latest.taken_at.startswith("2026-12-21T09:00:00")
    assert [model.ref for model in latest.models] == [VIBE_ALIAS]
    # Neither the vanished ref's own row nor a NOT_OFFERED one: the model never left.
    assert all(row.ref != VIBE_BUILTIN for row in latest.eligibility)
    assert all(row.reason is not EligibilityReason.NOT_OFFERED for row in latest.eligibility)
    assert model_watch.model_state(db)["vibe"]["models_checked_at"] == NOW.isoformat()
    assert model_watch.model_state(db)["vibe"]["models_changed_at"] is None


def test_a_model_of_another_effort_that_goes_is_still_a_removal(tmp_path: Path) -> None:
    """The comparison is provider model *and* effort: the high-thinking ref went while the max-thinking one stayed."""
    db = _db(tmp_path)
    gone = _vibe_model("vibe:deepseek-v4-1-flash-1017", "deepseek-v4-1-flash-1017", "high")
    stayed = _vibe_model(VIBE_ALIAS, "deepseek-v4-1-flash-1017", "max")
    _snapshot(db, [gone, stayed])

    document = model_watch.check_model_lists(db, backends=[Listing("vibe", [], entries=[stayed])], now=NOW)

    assert document["merged"] == {}
    assert document["changed"][0]["removed"] == [gone.ref]


def test_an_addition_beside_a_vanished_alias_reports_only_the_addition(tmp_path: Path) -> None:
    """The issue's own shape: the update's new models are reported, the two duplicate aliases are not."""
    db = _db(tmp_path)
    builtin = _vibe_model(VIBE_BUILTIN, "deepseek-v4-1-flash-1017", "high")
    alias = _vibe_model(VIBE_ALIAS, "deepseek-v4-1-flash-1017", "high")
    fresh = _vibe_model("vibe:mistral-5-0-flash", "mistral-5-0-flash", "high", family="mistral")
    _snapshot(db, [builtin, alias])
    events: list[tuple[str, dict[str, Any]]] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("vibe", [], entries=[alias, fresh])], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
    )

    change = document["changed"][0]
    assert change["added"] == [fresh.ref]
    assert change["removed"] == []
    assert document["merged"] == {"vibe": [VIBE_BUILTIN]}
    assert events == [("MODELS_CHANGED", {"backend": "vibe", "added": [fresh.ref], "removed": []})]
    assert sorted(model.ref for model in discovery.latest_snapshot(db).models) == sorted([VIBE_ALIAS, fresh.ref])


def test_without_a_snapshot_there_is_nothing_to_compare(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[str] = []

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [KEPT])], now=NOW, log=lambda event, **fields: events.append(event)
    )

    assert document["reason"] == model_watch.NO_SNAPSHOT
    assert document["changed"] == []
    assert events == []


# --- the routing table -----------------------------------------------------------------------------------------------

def test_the_change_record_says_no_table_change_when_the_table_keeps_its_models(tmp_path: Path) -> None:
    """A removed model the ACTIVE table does not name is news, but it needs no new table."""
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT), _model("ollama:other-model"), _model(ADDED)])
    _active_table(db, {"ENTRY": [ADDED], "STANDARD": [ADDED], "CRITICAL": ["ollama:other-model"],
                       "CATASTROPHIC": ["ollama:other-model"]},
                  families={ADDED: "qwen", "ollama:other-model": "qwen"})
    assert model_registry.load_active_routing_table(db_path=db) is not None  # the table really loads

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [ADDED, "ollama:other-model"])], now=NOW,
        propose=lambda path: pytest.fail("a model the table does not name was removed"),
    )

    assert document["changed"][0]["removed"] == [KEPT]
    assert document["changed"][0]["action"] == model_watch.ACTION_NO_TABLE_CHANGE
    assert document["changed"][0]["table_version_id"] is None


def _proposal_ready(db: Path, monkeypatch: pytest.MonkeyPatch, refs: list[str]) -> None:
    """The probes and the gate runs a v2 proposal needs, so a real proposal can be built from the snapshot."""
    for ref in refs:
        _probe(db, ref)
    gates = {ref: {"complete": True, "find_accuracy": 0.95, "verify_accuracy": 0.95, "tokens_per_call": 900,
                   "latency_median": 5.0} for ref in refs}
    monkeypatch.setattr(proposals, "_measurements", lambda _db: dict(gates))


def test_a_removed_model_in_the_active_table_is_replaced_when_auto_approval_is_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The promise: a removed model is never dispatched, so the table must stop naming it."""
    db = _db(tmp_path)
    llama, qwen, gone = "ollama:alpha-llama", "ollama:beta-qwen", "ollama:gamma-old"
    _snapshot(db, [_model(llama, "llama"), _model(qwen, "qwen"), _model(gone, "llama")])
    _proposal_ready(db, monkeypatch, [llama, qwen, gone])
    _active_table(db, {"ENTRY": [gone], "STANDARD": [gone], "CRITICAL": [qwen], "CATASTROPHIC": [qwen]},
                  families={gone: "llama", qwen: "qwen"})
    proposals.set_auto_approve(db, True, decided_by="alice")

    document = model_watch.check_model_lists(
        db, backends=[Listing("ollama", [llama, qwen])], now=NOW,
    )

    change = document["changed"][0]
    assert change["removed"] == [gone]
    assert change["action"] == model_watch.ACTION_ACTIVATED, document
    table = model_registry.load_active_routing_table(db_path=db)
    named = {ref for refs in table.assignments.values() for ref in refs}
    assert gone not in named
    assert table.version != "RT-old"
    assert change["table_version_id"] == table.version
    # Every model the new table names is still offered, so nothing it dispatches to is missing.
    assert named <= {llama, qwen}
    # The owner hears about it in the alert, with the removed model and the review command for the added one.
    alert = next(entry for entry in _alert_document(db, tmp_path)["alerts"] if entry["code"] == "models_changed")
    assert "removed ollama:gamma-old" in alert["detail"]
    assert "a new table without it is active now" in alert["detail"]
    assert alert["remedy"]["command"] == "agimaestro models review"


def test_a_removed_model_in_the_active_table_waits_for_approval_when_auto_approval_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    llama, qwen, gone = "ollama:alpha-llama", "ollama:beta-qwen", "ollama:gamma-old"
    _snapshot(db, [_model(llama, "llama"), _model(qwen, "qwen"), _model(gone, "llama")])
    _proposal_ready(db, monkeypatch, [llama, qwen, gone])
    _active_table(db, {"ENTRY": [gone], "STANDARD": [gone], "CRITICAL": [qwen], "CATASTROPHIC": [qwen]},
                  families={gone: "llama", qwen: "qwen"})
    if proposals.auto_approve_enabled(db):  # the setting lives in the data directory: say it is off here
        proposals.set_auto_approve(db, False, decided_by="alice")

    document = model_watch.check_model_lists(db, backends=[Listing("ollama", [llama, qwen])], now=NOW)

    change = document["changed"][0]
    assert change["action"] == model_watch.ACTION_PROPOSAL_WAITING, document
    assert change["table_version_id"]
    # Nothing was activated: the table still names the model the backend no longer offers, and the proposal waits.
    assert model_registry.load_active_routing_table(db_path=db).version == "RT-old"
    assert proposals.pending_proposal(db)["version_id"] == change["table_version_id"]
    alert = next(entry for entry in _alert_document(db, tmp_path)["alerts"] if entry["code"] == "models_changed")
    assert "waits for your approval" in alert["detail"]
    assert alert["remedy"]["command"] == f"agimaestro models proposal approve {change['table_version_id']}"


def test_a_proposal_that_cannot_be_made_is_reported_with_its_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT), _model(ADDED)])
    _active_table(db, {"ENTRY": [KEPT], "STANDARD": [KEPT], "CRITICAL": [ADDED], "CATASTROPHIC": [ADDED]},
                  families={KEPT: "qwen", ADDED: "qwen"})

    def broken(_path: Path) -> dict[str, Any]:
        raise RuntimeError("the proposal exploded")

    document = model_watch.check_model_lists(db, backends=[Listing("ollama", [ADDED])], now=NOW, propose=broken)

    change = document["changed"][0]
    assert change["action"] == model_watch.ACTION_PROPOSAL_FAILED
    stored = _changes(db)[0]
    assert "the proposal exploded" in str(stored["detail"])


def test_the_proposal_is_the_shared_documents_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The watch calls ``model_ops.propose_document`` (which refreshes the eligibility table first), not its own."""
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT), _model(ADDED)])
    _active_table(db, {"ENTRY": [KEPT], "STANDARD": [KEPT], "CRITICAL": [ADDED], "CATASTROPHIC": [ADDED]},
                  families={KEPT: "qwen", ADDED: "qwen"})
    asked: list[Path] = []

    def fake_propose(path: Path) -> dict[str, Any]:
        asked.append(path)
        return {"status": "PROPOSAL", "version_id": "RT-PROPOSED", "auto_approval": {"status": "OFF"}}

    monkeypatch.setattr("agi_maestro.model_ops.propose_document", fake_propose)

    document = model_watch.check_model_lists(db, backends=[Listing("ollama", [ADDED])], now=NOW)

    assert asked == [db]
    assert document["changed"][0]["action"] == model_watch.ACTION_PROPOSAL_WAITING
    assert document["changed"][0]["table_version_id"] == "RT-PROPOSED"


# --- what the owner sees ---------------------------------------------------------------------------------------------

def _alert_document(db: Path, home: Path, *, now: datetime = NOW) -> dict[str, Any]:
    return alerts.collect(db, home, {}, now=now, autostart={"platform": "linux", "supported": True,
                                                            "installed": True, "enabled": True})


def test_the_alert_names_what_was_added_and_removed(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT)])
    model_watch.check_model_lists(db, backends=[Listing("ollama", [ADDED])], now=NOW)

    document = _alert_document(db, tmp_path)
    alert = next(entry for entry in document["alerts"] if entry["code"] == "models_changed")

    assert alert["id"] == "models_changed:models-ollama"
    assert alert["severity"] == "info"
    assert alert["subject"] == {"kind": "engine", "id": "models-ollama", "label": "ollama model list"}
    assert alert["title"] == "ollama: the model list changed"
    assert alert["detail"].startswith(f"ollama: added {ADDED}, removed {KEPT}.")
    # The advisor's review places an added model (ADR 0024 §2): the alert says so and names the command that asks now.
    assert "advisor's next review places the added models" in alert["detail"]
    assert alert["remedy"]["command"] == "agimaestro models review"
    assert alert["remedy"]["screen"] == "/ui/models"
    assert alert["since"] == NOW.isoformat()
    assert alert["params"]["added_models"] == [ADDED]
    assert alert["params"]["removed_models"] == [KEPT]
    assert alert["params"]["added_count"] == 1
    assert alert["params"]["removed_count"] == 1


def test_a_removal_without_an_addition_is_reported_alone(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, [_model(KEPT), _model(ADDED)])
    model_watch.check_model_lists(db, backends=[Listing("ollama", [ADDED])], now=NOW)

    alert = next(entry for entry in _alert_document(db, tmp_path)["alerts"] if entry["code"] == "models_changed")

    assert alert["detail"].startswith(f"ollama: removed {KEPT}.")
    assert "added models" not in alert["detail"]  # nothing was added: nothing to place


def test_a_change_older_than_seven_days_is_no_longer_news(tmp_path: Path) -> None:
    db = _db(tmp_path)
    model_watch.record_change(db, "ollama", added=[ADDED], removed=[KEPT], now=NOW - timedelta(days=8))

    document = _alert_document(db, tmp_path)

    assert "models_changed:models-ollama" not in {alert["id"] for alert in document["alerts"]}


def test_the_alert_texts_are_in_english_and_turkish() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui" / "i18n"
    en = json.loads((root / "en.json").read_text(encoding="utf-8"))
    tr = json.loads((root / "tr.json").read_text(encoding="utf-8"))

    keys = ("alerts.code.modelsChanged.title", "alerts.code.modelsChanged.detail", "alerts.code.modelsChanged.remedy")
    for key in keys:
        assert en.get(key, "").strip(), key
        assert tr.get(key, "").strip(), key
        assert _placeholders(en[key]) == _placeholders(tr[key]), key
    assert "model list changed" in en["alerts.code.modelsChanged.title"]
    assert "model listesi" in tr["alerts.code.modelsChanged.title"]


def test_the_gui_knows_the_code_and_its_catalog_keys() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui"
    source = (root / "models" / "alerts.js").read_text(encoding="utf-8")
    assert "models_changed: Object.freeze({" in source
    for key in ("alerts.code.modelsChanged.title", "alerts.code.modelsChanged.detail",
                "alerts.code.modelsChanged.remedy"):
        assert key in source


def _placeholders(text: str) -> set[str]:
    import re

    return set(re.findall(r"\{([a-zA-Z0-9_]+)\}", text))


# --- the schema ------------------------------------------------------------------------------------------------------

def test_the_record_is_a_sibling_table_with_the_moments_on_cli_updates(tmp_path: Path) -> None:
    """Migration 51 is additive: two columns on ``cli_updates`` and one table for the changes."""
    db = _db(tmp_path)
    with connect(db) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(cli_updates)").fetchall()}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"models_checked_at", "models_changed_at"} <= columns
    assert "model_list_changes" in tables
    # An older row keeps its version columns: nothing the version check wrote is lost.
    model_watch.record_models_checked(db, "ollama", now=NOW)
    row = _rows(db, "SELECT * FROM cli_updates WHERE backend='ollama'")[0]
    assert row["models_checked_at"] == NOW.isoformat()
    assert row["version"] is None and row["checked_at"] == NOW.isoformat()
