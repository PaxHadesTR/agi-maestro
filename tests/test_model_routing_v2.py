"""ADR 0011 §6 (step 5b): a routing table of ranked candidates per tier, built from the discovery facts.

Every backend here is a fake and every database is a temp file: no test starts a real CLI. The gate measurements are
injected through ``model_routing_proposals._measurements`` (the seam the engine reads), keyed as
``model_benchmarks.measurements`` documents: the bare slug for agy, the qualified ref for every other backend.
"""

from __future__ import annotations

import json
import sys
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from agi_maestro import cli
from agi_maestro import discovery
from agi_maestro import model_catalog as cat
from agi_maestro import model_notices as mn
from agi_maestro import model_probes as mp
from agi_maestro import model_registry as reg
from agi_maestro import model_routing_proposals as rp
from agi_maestro.backends.base import (
    Discovery,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    canonical_line,
)
from agi_maestro.db import connect, initialize
from agi_maestro.model_policy import ModelRoutingRequest, route_model
from agi_maestro.model_registry import RoutingTable, RoutingTableError, RoutingTier

BASE = {"ENTRY": "agy:gemini-4-hydrogen-medium", "STANDARD": "agy:gemini-4-hydrogen-high",
        "CRITICAL": "agy:gemini-4-argon-medium", "CATASTROPHIC": "agy:gemini-4-argon-high"}


# --- helpers -----------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    return path


def _model(ref: str, family: str, *, pool: str | None = None) -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug),
                     effort=reg.model_effort(slug), quota_pool=pool)


def _active(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.ACTIVE, reason=None, detail="")


def _reserve(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.RESERVE, reason=EligibilityReason.QUOTA_TOO_SMALL,
                          detail="free plan")


def _save(db: Path, models: list[ModelInfo], rows: list[EligibilityRow],
          quota: list[tuple[str, QuotaReading]] | None = None,
          plans: dict[str, str] | None = None) -> None:
    """Store one snapshot. ``plans`` is the plan a backend reported, which is what a RESERVE row comes from."""
    backends = sorted({model.backend for model in models})
    snapshot = discovery.Snapshot(
        taken_at="2026-11-27T12:00:00.000000Z",
        host=discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=1, gpus=[], data_dir="C:/x"),
        discoveries=[Discovery(backend=backend, installed=True, logged_in=True,
                               plan=(plans or {}).get(backend)) for backend in backends],
        models=list(models), quota=list(quota or ()), eligibility=list(rows),
    )
    discovery.save_snapshot(db, snapshot)


def _gate(find: float | None, verify: float | None, tokens: int | None) -> dict[str, Any]:
    return {"complete": True, "find_accuracy": find, "verify_accuracy": verify,
            "tokens_per_call": tokens, "latency_per_call": 10.0}


def _gates(monkeypatch: pytest.MonkeyPatch, gates: dict[str, dict[str, Any]]) -> None:
    monkeypatch.setattr(rp, "_measurements", lambda _db: gates)


def _published(db: Path, index: dict[str, float]) -> None:
    """Verified published Intelligence Index per catalogue slug (line + effort), as ``model_evidence`` stores it."""
    scores = [{"model_line": reg.model_line(slug), "effort": reg.model_effort(slug) or "unspecified",
               "benchmark": "aa_index", "value": value, "reported_by": "independent"}
              for slug, value in index.items()]
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO model_evidence_reports(report_id, backend, researcher_model, target_lines_json, status, "
            "scores_json, rejected_json, web_tool_calls, issues_json, created_at) "
            "VALUES(?, 'agy', 'gemini-4-hydrogen-high', '{}', 'COMPLETED', ?, '[]', 3, '[]', ?)",
            (f"E-{uuid.uuid4().hex[:8]}", json.dumps(scores),
             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")),
        )
        conn.commit()


def _probe(db: Path, ref: str) -> None:
    backend, _, slug = ref.partition(":")
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _active_row(db: Path, assignments: dict[str, Any], version: str = "RT-active",
                evidence: dict[str, Any] | None = None) -> None:
    with connect(db) as conn:
        conn.execute("DELETE FROM routing_table_versions WHERE host=? AND status='ACTIVE'",
                     (reg.current_host_app(),))
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES(?, ?, 'ACTIVE', ?, ?, 't', 't', 'tester')",
            (version, reg.current_host_app(), json.dumps(assignments), json.dumps(evidence or {})),
        )
        conn.commit()


def _build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, models: list[ModelInfo],
           rows: list[EligibilityRow], gates: dict[str, dict[str, Any]],
           published: dict[str, float] | None = None,
           quota: list[tuple[str, QuotaReading]] | None = None) -> tuple[Path, dict[str, Any] | None]:
    db = _db(tmp_path)
    _save(db, models, rows, quota)
    if published:
        _published(db, published)
    _gates(monkeypatch, gates)
    return db, rp.build_v2_proposal(db)


def _gate_of(ref: str) -> dict[str, Any]:
    backend, _, slug = ref.partition(":")
    return GATES[slug if backend == "agy" else ref]


# The scenario the engine tests share: two families, one scarce pool, one RESERVE backend.
MODELS = [
    _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-argon-high", "gemini", pool="Gemini 4 Argon"),
    _model("vibe:glm-5-3", "glm", pool="Vibe"),
    _model("codex:gpt-5-2", "gpt", pool="Codex"),
]
ROWS = [_active("agy:gemini-4-neon-high"), _active("agy:gemini-4-hydrogen-high"),
        _active("agy:gemini-4-argon-high"), _active("vibe:glm-5-3"), _reserve("codex:gpt-5-2")]
GATES = {
    "gemini-4-neon-high": _gate(0.97, 0.95, 28000),
    "gemini-4-hydrogen-high": _gate(0.97, 0.90, 22000),
    "gemini-4-argon-high": _gate(0.96, 0.958, 31000),
    "vibe:glm-5-3": _gate(0.90, 0.92, 12000),
    "codex:gpt-5-2": _gate(0.99, 0.99, 5000),
}
PUBLISHED = {"gemini-4-neon-high": 62.0, "gemini-4-hydrogen-high": 58.0, "gemini-4-argon-high": 60.0}
QUOTA = [
    ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, source="agy /usage")),
    ("agy", QuotaReading(pool="Gemini 4 Argon", percent_left=10.0, source="agy /usage")),
    ("vibe", QuotaReading(pool="Vibe", percent_left=90.0, source="vibe")),
    ("codex", QuotaReading(pool="Codex", percent_left=5.0, source="codex")),
]


@pytest.fixture()
def scenario(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, dict[str, Any]]:
    db, result = _build(tmp_path, monkeypatch, models=MODELS, rows=ROWS, gates=GATES, published=PUBLISHED,
                        quota=QUOTA)
    assert result is not None
    return db, result


# --- table format ------------------------------------------------------------------------------------

def _row(assignments: Any, *, host: str | None = None, version: str = "RT-1",
         status: str = "ACTIVE") -> dict[str, Any]:
    return {"version_id": version, "host": host or reg.current_host_app(), "status": status,
            "assignments_json": json.dumps(assignments), "decided_by": "tester", "decided_at": "t"}


def test_both_stored_forms_load_and_the_new_one_round_trips() -> None:
    old = reg.table_from_row(_row(BASE))
    assert old.candidates_for(RoutingTier.STANDARD) == ("agy:gemini-4-hydrogen-high",)
    assert old.model_for(RoutingTier.STANDARD) == "agy:gemini-4-hydrogen-high"

    new = reg.table_from_row(_row({**BASE, "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:glm-5-3"]}))
    assert new.candidates_for(RoutingTier.STANDARD) == ("agy:gemini-4-hydrogen-high", "vibe:glm-5-3")
    assert new.model_for(RoutingTier.STANDARD) == "agy:gemini-4-hydrogen-high"
    assert new.to_dict()["assignments"]["STANDARD"] == ["agy:gemini-4-hydrogen-high", "vibe:glm-5-3"]

    table = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST", assignments=MappingProxyType({
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium", "vibe:glm-5-3"),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high",),
        RoutingTier.CRITICAL: ("agy:gemini-4-argon-medium", "vibe:glm-5-3"),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high",),
    }))
    again = reg.table_from_row(_row(table.to_dict()["assignments"]))
    assert again.to_dict()["assignments"] == table.to_dict()["assignments"]
    assert again.candidates_for(RoutingTier.ENTRY) == ("agy:gemini-4-hydrogen-medium", "vibe:glm-5-3")


def test_a_bare_slug_is_still_read_as_an_agy_model() -> None:
    table = reg.table_from_row(_row({**BASE, "ENTRY": ["gemini-4-hydrogen-medium"]}))
    assert table.candidates_for(RoutingTier.ENTRY) == ("agy:gemini-4-hydrogen-medium",)


def test_current_host_app_is_the_installation_and_ignores_the_environment(tmp_path: Path,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    for value in ("claude_code", "totally-unknown-host", ""):
        monkeypatch.setenv("AGI_MAESTRO_HOST_APP", value)
        assert reg.current_host_app() == reg.HOST_AGIMAESTRO
    # No approved table: the program refuses to route instead of using a table written by hand (ADR 0011 §8).
    with pytest.raises(RoutingTableError, match="models setup"):
        reg.get_active_routing_table(db_path=tmp_path / "none.db")


# --- validation --------------------------------------------------------------------------------------

def _table(**overrides: Any) -> RoutingTable:
    assignments: dict[RoutingTier, Any] = {
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium",),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high",),
        RoutingTier.CRITICAL: ("agy:gemini-4-argon-medium",),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high",),
    }
    assignments.update({RoutingTier[name]: refs for name, refs in overrides.items()})
    return RoutingTable(host=reg.current_host_app(), version="test", source="TEST",
                        assignments=MappingProxyType(assignments))


def test_the_default_shape_validates() -> None:
    reg.validate_routing_table(_table())


def test_an_empty_tier_is_rejected() -> None:
    with pytest.raises(RoutingTableError, match="has no candidate"):
        reg.validate_routing_table(_table(ENTRY=()))


def test_a_duplicate_ref_inside_a_tier_is_rejected() -> None:
    with pytest.raises(RoutingTableError, match="repeats candidate"):
        reg.validate_routing_table(_table(ENTRY=("agy:gemini-4-hydrogen-medium", "agy:gemini-4-hydrogen-medium")))


def test_a_duplicate_is_detected_on_the_qualified_ref() -> None:
    # The bare slug and the qualified ref are the same model, and so is another casing.
    with pytest.raises(RoutingTableError, match="repeats candidate"):
        reg.validate_routing_table(_table(ENTRY=("agy:gemini-4-hydrogen-medium", "gemini-4-hydrogen-medium")))
    with pytest.raises(RoutingTableError, match="repeats candidate"):
        reg.validate_routing_table(_table(ENTRY=("agy:gemini-4-hydrogen-medium", "AGY:Gemini-4-Hydrogen-Medium")))


def test_the_line_rule_applies_to_every_standard_candidate() -> None:
    # CRITICAL is off the line of the second STANDARD candidate but on the line of the first.
    table = _table(STANDARD=("agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"),
                   CRITICAL=("agy:gemini-4-hydrogen-medium",),
                   CATASTROPHIC=("agy:gemini-4-neon-xhigh",))
    with pytest.raises(RoutingTableError, match="different model line") as excinfo:
        reg.validate_routing_table(table)
    assert "gemini-4-hydrogen-high" in str(excinfo.value)


def test_the_family_rule_applies_when_two_families_exist() -> None:
    table = _table(STANDARD=("agy:gemini-4-hydrogen-high", "vibe:glm-5-3"),
                   CRITICAL=("agy:gemini-4-argon-medium",),
                   CATASTROPHIC=("agy:gemini-4-argon-high",))
    with pytest.raises(RoutingTableError, match="another family"):
        reg.validate_routing_table(table)
    # one candidate of the other family in each critical tier satisfies it
    reg.validate_routing_table(_table(STANDARD=("agy:gemini-4-hydrogen-high", "vibe:glm-5-3"),
                                      CRITICAL=("agy:gemini-4-argon-medium", "vibe:glm-5-3"),
                                      CATASTROPHIC=("agy:gemini-4-argon-high", "vibe:glm-5-3")))


def test_the_family_rule_needs_one_verifier_that_is_also_on_another_line() -> None:
    # CRITICAL holds a verifier on another line of the STANDARD model's own family and a verifier of another family
    # on the STANDARD model's own line: neither is both, so the critical tier cannot verify independently.
    table = _table(STANDARD=("agy:gemini-4-hydrogen-high",),
                   CRITICAL=("agy:gemini-4-argon-medium", "vibe:gemini-4-hydrogen-high"),
                   CATASTROPHIC=("agy:gemini-4-argon-high", "vibe:gemini-4-hydrogen-high"))
    with pytest.raises(RoutingTableError, match="another family"):
        reg.validate_routing_table(table, {"vibe:gemini-4-hydrogen-high": "glm"})
    # one verifier that is both on another line and of another family satisfies the rule
    reg.validate_routing_table(_table(STANDARD=("agy:gemini-4-hydrogen-high",),
                                      CRITICAL=("agy:gemini-4-argon-medium", "vibe:glm-5-3"),
                                      CATASTROPHIC=("agy:gemini-4-argon-high", "vibe:glm-5-3")),
                               {"vibe:glm-5-3": "glm"})


def test_an_unknown_family_counts_as_the_same_family() -> None:
    # "zai-glm-5-3-flash" is a Vibe alias: the slug prefix says nothing, so the guess is "unknown" and the hard
    # policy denies it (fail closed) unless the builder resolves the family.
    table = _table(STANDARD=("agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"),
                   CRITICAL=("agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"),
                   CATASTROPHIC=("agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"))
    with pytest.raises(RoutingTableError, match="not allowed"):
        reg.validate_routing_table(table)
    # the builder's families mapping resolves the alias, and then the table is valid
    reg.validate_routing_table(table, {"vibe:zai-glm-5-3-flash": "glm"})


@pytest.mark.parametrize("family", [None, "", "   ", 5, "unknown", "UNKNOWN", "*"])
def test_an_unknown_family_is_never_another_family(family: Any) -> None:
    """None, empty, non-string, "unknown" and the wildcard are all unknown: they never count as another family."""
    family_of = reg._family_of({"vibe:zai-glm-5-3-flash": family})
    assert family_of("vibe:zai-glm-5-3-flash") == "unknown"
    assert not reg._other_family("vibe:zai-glm-5-3-flash", "agy:gemini-4-hydrogen-high", family_of)
    assert not reg._other_family("agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash", family_of)
    # without a mapping the slug prefix says nothing either
    assert not reg._other_family("vibe:zai-glm-5-3-flash", "agy:gemini-4-hydrogen-high", reg._family_of(None))
    # two known families still count
    assert reg._other_family("vibe:glm-5-3", "agy:gemini-4-hydrogen-high", reg._family_of(None))


@pytest.mark.parametrize("family", ["unknown", "*", "", None])
def test_an_explicit_unknown_family_fails_the_hard_policy_closed(family: Any) -> None:
    with pytest.raises(RoutingTableError, match="not allowed"):
        reg.validate_routing_table(_table(), {"agy:gemini-4-hydrogen-high": family})


def test_a_vibe_alias_with_a_known_family_validates_and_routes() -> None:
    table = _table(STANDARD=("agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"),
                   CRITICAL=("agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"),
                   CATASTROPHIC=("agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"))
    families = {"vibe:zai-glm-5-3-flash": "glm"}
    reg.validate_routing_table(table, families)
    carried = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST",
                           assignments=table.assignments, families=families)
    assert carried.family_of("vibe:zai-glm-5-3-flash") == "glm"
    decision = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=carried)
    assert decision.selected_model.value == "gemini-4-hydrogen-high" and not decision.is_blocked


def test_an_approved_table_is_validated_with_the_families_in_its_evidence(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assignments = {**BASE, "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"],
                   "CRITICAL": ["agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"],
                   "CATASTROPHIC": ["agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"]}
    evidence = {"engine": "v2", "candidates": {"vibe:zai-glm-5-3-flash": {"family": "glm"}}}
    _active_row(db, assignments, evidence=evidence)
    table = reg.get_active_routing_table(db_path=db)
    assert table.family_of("vibe:zai-glm-5-3-flash") == "glm"
    # without the recorded family the alias is unknown and the approved table fails closed
    _active_row(db, assignments, evidence={})
    with pytest.raises(RoutingTableError, match="not allowed"):
        reg.get_active_routing_table(db_path=db)


# --- the v2 engine -----------------------------------------------------------------------------------

def test_only_active_models_enter_the_table(scenario: tuple[Path, dict[str, Any]]) -> None:
    _db_path, result = scenario
    assert result["status"] == "PROPOSAL"
    every = [ref for refs in result["assignments"].values() for ref in refs]
    assert "codex:gpt-5-2" not in every  # RESERVE never enters the table; the dispatcher handles it (5c)
    assert "codex:gpt-5-2" not in result["evidence"]["candidates"]
    assert set(every) == {"agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high",
                          "agy:gemini-4-argon-high", "vibe:glm-5-3"}


def test_an_escalation_model_never_enters_the_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The advisor's models are escalation candidates only (ADR 0012 §7): the router ranks ACTIVE models only."""
    models = MODELS + [_model("claude:opus", "claude")]
    rows = ROWS + [
        EligibilityRow(ref="claude:opus", state=Eligibility.ESCALATION,
                       reason=EligibilityReason.ADVISOR_ESCALATION, detail="the advisor's backend")
    ]
    gates = {**GATES, "claude:opus": _gate(0.99, 0.99, 5000)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=rows, gates=gates,
                              published=PUBLISHED, quota=QUOTA)

    assert result is not None and result["status"] == "PROPOSAL"
    every = [ref for refs in result["assignments"].values() for ref in refs]
    assert "claude:opus" not in every
    assert "claude:opus" not in result["evidence"]["candidates"]


def test_no_accuracy_floor_refuses_a_candidate(scenario: tuple[Path, dict[str, Any]]) -> None:
    """The floors are gone (ADR 0024 §4): the measurement is recorded next to a candidate, never held against it."""
    _db_path, result = scenario
    assert not hasattr(rp, "AUTO_MIN_ACCURACY") and not hasattr(rp, "TIER_KIND")
    for entry in result["rationale"]:
        tier = RoutingTier[entry["tier"]]
        assert entry["excluded"] == [], entry["tier"]
        assert entry["candidates"], entry["tier"]
        for candidate in entry["candidates"]:
            gate = _gate_of(candidate["ref"])
            assert candidate["find_accuracy"] == gate["find_accuracy"]
            assert candidate["verify_accuracy"] == gate["verify_accuracy"]
            assert candidate["gate_accuracy"] == gate[f"{rp.TIER_WORK_KIND[tier]}_accuracy"]


def test_a_model_below_an_old_tier_floor_is_a_candidate_everywhere(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A model that finds well and verifies badly was refused by CRITICAL and CATASTROPHIC; nothing refuses it now."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-medium", "gemini", pool="Gemini 4 Argon"),
              _model("agy:gemini-4-hydrogen-low", "gemini", pool="Gemini Models")]
    gates = {"gemini-4-neon-high": _gate(0.97, 0.95, 28000),
             "gemini-4-argon-medium": _gate(0.96, 0.95, 31000),
             "gemini-4-hydrogen-low": _gate(0.95, 0.70, 9000)}  # finds well, cannot verify
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"):
        assert "agy:gemini-4-hydrogen-low" in result["assignments"][tier], tier
    critical = next(entry for entry in result["rationale"] if entry["tier"] == "CRITICAL")
    assert critical["excluded"] == []
    low = next(c for c in critical["candidates"] if c["ref"] == "agy:gemini-4-hydrogen-low")
    assert (low["verify_accuracy"], low["find_accuracy"]) == (0.70, 0.95)


def test_the_ranking_is_band_then_success_rate_then_index(scenario: tuple[Path, dict[str, Any]]) -> None:
    """ADR 0024 §5: the band first, then the real-work success rate (none: 0.8), then the published index."""
    _db_path, result = scenario
    assert result["assignments"] == {
        # Every candidate has the same success rate (no real work was recorded), so inside band 0 the published
        # index decides: Neon 62, Argon 60, Hydrogen 58. GLM publishes nothing (band 2) and goes last.
        "ENTRY": ["agy:gemini-4-neon-high", "agy:gemini-4-argon-high", "agy:gemini-4-hydrogen-high",
                  "vibe:glm-5-3"],
        "STANDARD": ["agy:gemini-4-neon-high", "agy:gemini-4-argon-high", "agy:gemini-4-hydrogen-high",
                     "vibe:glm-5-3"],
        # CRITICAL: Neon and Argon are in band 0, Hydrogen (58) falls to band 1 (published, below the band); a model
        # with a published result always goes before one without, so GLM is last
        "CRITICAL": ["agy:gemini-4-neon-high", "agy:gemini-4-argon-high", "agy:gemini-4-hydrogen-high",
                     "vibe:glm-5-3"],
        # CATASTROPHIC tolerates no gap: only Neon is in band 0; band 1 is ordered by published index (Argon 60
        # before Hydrogen 58); GLM (no published index) is band 2
        "CATASTROPHIC": ["agy:gemini-4-neon-high", "agy:gemini-4-argon-high", "agy:gemini-4-hydrogen-high",
                         "vibe:glm-5-3"],
    }
    entry = result["assignments"]["ENTRY"]
    # a published result inside the band beats a cheaper model without one
    assert entry.index("agy:gemini-4-argon-high") < entry.index("vibe:glm-5-3")
    assert entry.index("agy:gemini-4-argon-high") == 1
    # the better published index leads, whatever the model costs per call
    assert entry.index("agy:gemini-4-neon-high") < entry.index("agy:gemini-4-argon-high")
    argon = next(c for c in result["rationale"][0]["candidates"] if c["ref"] == "agy:gemini-4-argon-high")
    neon = next(c for c in result["rationale"][0]["candidates"] if c["ref"] == "agy:gemini-4-neon-high")
    assert neon["index"] > argon["index"] and neon["cost"] < argon["cost"]
    assert argon["scarce"] is True and argon["quota_percent_left"] == 10.0
    assert argon["cost"] == 31000


def test_band_one_orders_by_published_index_before_cost(scenario: tuple[Path, dict[str, Any]]) -> None:
    _db_path, result = scenario
    catastrophic = result["assignments"]["CATASTROPHIC"]
    # Argon (index 60, 31000 tokens, scarce) and Hydrogen (index 58, 22000 tokens) are both below the band: the
    # stronger published model comes first even though it costs more per call.
    assert catastrophic.index("agy:gemini-4-argon-high") < catastrophic.index("agy:gemini-4-hydrogen-high")
    argon = next(c for c in result["rationale"][3]["candidates"] if c["ref"] == "agy:gemini-4-argon-high")
    hydrogen = next(c for c in result["rationale"][3]["candidates"] if c["ref"] == "agy:gemini-4-hydrogen-high")
    assert argon["band"] == hydrogen["band"] == 1
    assert argon["index"] > hydrogen["index"] and argon["cost"] > hydrogen["cost"]


def test_a_model_without_a_gate_run_is_still_a_candidate(tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    """No gate run is no reason to leave a model out (ADR 0024 §4): its facts simply carry no measurement."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    gates = {"gemini-4-neon-high": _gate(0.95, 0.95, 10000),
             "gemini-4-hydrogen-high": _gate(0.95, 0.95, 11000),
             "gemini-4-argon-high": _gate(0.95, 0.95, 12000)}  # GLM never ran the gate at all
    db, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                        gates=gates)
    assert result["evidence"]["not_comparable"] == {}
    assert "vibe:glm-5-3" in [ref for refs in result["assignments"].values() for ref in refs]
    # The facts keep an empty gate document, never a made-up measurement.
    facts = rp._facts_bundle(db, reg.current_host_app())["facts"]
    assert facts["vibe:glm-5-3"]["gate"] == {}
    assert facts["vibe:glm-5-3"]["success_rate"] is None and facts["vibe:glm-5-3"]["broken"] is False
    assert facts["vibe:glm-5-3"]["outcome"] == {}
    glm = result["evidence"]["candidates"]["vibe:glm-5-3"]
    assert glm["find_accuracy"] is None and glm["verify_accuracy"] is None


def test_models_without_a_published_index_are_ordered_by_success_rate_then_cost(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Inside a band the real-work success rate decides, then cost: the gate accuracy is only reported."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe"),
              _model("vibe:deepseek-v4", "deepseek", pool="Vibe")]
    gates = {"gemini-4-neon-high": _gate(0.97, 0.95, 28000),
             "vibe:glm-5-3": _gate(0.95, 0.95, 40000),
             "vibe:deepseek-v4": _gate(0.85, 0.95, 9000)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates, published={"gemini-4-neon-high": 62.0})
    # Neon publishes an index (band 0); the two others publish none and no real work was recorded, so the cheaper
    # one goes first, whatever their gate accuracy was.
    assert result["assignments"]["STANDARD"] == ["agy:gemini-4-neon-high", "vibe:deepseek-v4", "vibe:glm-5-3"]


def test_the_cap_keeps_one_candidate_of_every_family(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-helium-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    gates = {"gemini-4-neon-high": _gate(0.95, 0.95, 10000),
             "gemini-4-hydrogen-high": _gate(0.95, 0.95, 11000),
             "gemini-4-argon-high": _gate(0.95, 0.95, 12000),
             "gemini-4-helium-high": _gate(0.95, 0.95, 13000),
             "vibe:glm-5-3": _gate(0.95, 0.95, 90000)}  # the most expensive: ranked fifth
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    standard = result["assignments"]["STANDARD"]
    # the cap is hard: the missing family's candidate evicts the lowest-ranked gemini, it is not appended
    assert len(standard) == rp.MAX_CANDIDATES_PER_TIER == 4
    assert standard == ["agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high", "agy:gemini-4-argon-high",
                        "vibe:glm-5-3"]
    assert "agy:gemini-4-helium-high" not in standard


def test_the_cap_is_exceeded_only_when_there_are_more_families_than_candidates(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe"),
              _model("vibe:deepseek-v4", "deepseek", pool="Vibe"),
              _model("codex:gpt-5-2", "gpt", pool="Codex"),
              _model("claude:claude-opus-5-5", "claude", pool="Claude")]
    gates = {"gemini-4-neon-high": _gate(0.95, 0.95, 10000),
             "vibe:glm-5-3": _gate(0.95, 0.95, 20000),
             "vibe:deepseek-v4": _gate(0.95, 0.95, 30000),
             "codex:gpt-5-2": _gate(0.95, 0.95, 40000),
             "claude:claude-opus-5-5": _gate(0.95, 0.95, 50000)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    standard = result["assignments"]["STANDARD"]
    # five families, so the family rule wins over the cap of four
    assert len(standard) == 5
    assert {ref.split(":")[0] for ref in standard} == {"agy", "vibe", "codex", "claude"}


def test_unresolved_when_no_candidate_is_on_another_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    models = [_model("agy:gemini-4-hydrogen-low", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-medium", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models")]
    gates = {"gemini-4-hydrogen-low": _gate(0.95, 0.95, 10000),
             "gemini-4-hydrogen-medium": _gate(0.95, 0.95, 11000),
             "gemini-4-hydrogen-high": _gate(0.95, 0.95, 12000)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    assert result["status"] == "UNRESOLVED"
    assert "different model line" in result["detail"]


def test_unresolved_when_the_critical_tier_has_no_other_family(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """Pins fill a critical tier with one family while the table holds two: the verifier is missing, so it is refused.

    The gate floor used to keep the other family out of CRITICAL all by itself; without it (ADR 0024 §4) the cap and
    the pins are what can leave a critical tier one-family, and the family rule still refuses that table.
    """
    models = [_model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-high", "gemini", pool="Gemini 4 Argon"),
              _model("agy:gemini-4-carbon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    gates = {key: _gate(0.95, 0.95, 10000) for key in
             ("gemini-4-hydrogen-high", "gemini-4-neon-high", "gemini-4-argon-high", "gemini-4-carbon-high",
              "vibe:glm-5-3")}
    monkeypatch.setattr(rp.model_pins, "load_pins", lambda *a, **k: {
        "CRITICAL": [f"agy:gemini-4-{line}-high" for line in ("hydrogen", "neon", "argon", "carbon")],
    })
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    assert result["status"] == "UNRESOLVED"
    assert "another family" in result["detail"]


def test_the_cap_keeps_one_candidate_of_every_family_without_an_exam(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """With no floor keeping a family out, the cap still keeps one of every family in a tier (ADR 0011 §6)."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-carbon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    gates = {key: _gate(0.95, 0.95, tokens) for key, tokens in
             (("gemini-4-neon-high", 10000), ("gemini-4-hydrogen-high", 11000), ("gemini-4-argon-high", 12000),
              ("gemini-4-carbon-high", 13000), ("vibe:glm-5-3", 90000))}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)
    assert result["assignments"]["CRITICAL"] == [
        "agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high", "agy:gemini-4-argon-high", "vibe:glm-5-3"]


def test_the_incumbent_rule_compares_the_exact_order(scenario: tuple[Path, dict[str, Any]]) -> None:
    """The order is the table: the same models in another order are a new table (ADR 0024 §2).

    A dispatch falls back to the next candidate of its tier, so ``[A, B, C]`` and ``[A, C, B]`` route differently. The
    model-set-plus-first-candidate comparison answered ``NO_CHANGE`` for the second one, so the owner's #2 pin, a
    broken fallback demoted to last and a spillover slot never reached the table while it was the incumbent.
    """
    db, first = scenario
    assert first["status"] == "PROPOSAL"
    _active_row(db, first["assignments"])
    assert rp.build_v2_proposal(db)["status"] == "NO_CHANGE"
    # the same refs in another order, with the same first candidates: a different table
    reordered = {tier: [refs[0], *reversed(refs[1:])] for tier, refs in first["assignments"].items()}
    reordered = {tier: refs for tier, refs in reordered.items() if refs != first["assignments"][tier]}
    assert reordered, "the scenario has a tier with a second candidate to move"
    _active_row(db, {**first["assignments"], **reordered})
    second = rp.build_v2_proposal(db)
    assert second["status"] == "PROPOSAL"
    assert second["assignments"] == first["assignments"]
    # the rationale says which tiers moved, in the same ordered comparison
    assert sorted(entry["tier"] for entry in second["rationale"] if entry["changed"]) == sorted(reordered)
    # another first candidate is a change
    swapped = {tier: [refs[1], refs[0], *refs[2:]] for tier, refs in first["assignments"].items()}
    _active_row(db, swapped)
    assert rp.build_v2_proposal(db)["status"] == "PROPOSAL"


def test_the_incumbent_rule_compares_qualified_refs(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, first = scenario
    # The stored table uses another casing: the comparison is on qualified refs, so it is still the same table.
    _active_row(db, {tier: [ref.upper() for ref in refs] for tier, refs in first["assignments"].items()})
    assert rp.build_v2_proposal(db)["status"] == "NO_CHANGE"


def test_a_new_proposal_withdraws_the_older_pending_one(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    first = rp.create_proposal(db)["version_id"]
    # A newer snapshot without one model changes the table, so the second proposal is a different one.
    _save(db, [m for m in MODELS if m.ref != "agy:gemini-4-argon-high"],
          [r for r in ROWS if r.ref != "agy:gemini-4-argon-high"], QUOTA)
    second = rp.create_proposal(db)["version_id"]
    statuses = {h["version_id"]: h["status"] for h in rp.table_history(db)}
    assert statuses[first] == "WITHDRAWN" and statuses[second] == "PROPOSED"


def test_without_a_snapshot_nothing_is_proposed(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert rp.build_v2_proposal(db) is None
    out = rp.create_proposal(db)
    assert out["status"] == "NO_SNAPSHOT" and "agimaestro agents" in out["detail"]
    assert rp.pending_proposal(db) is None


# --- automatic approval ------------------------------------------------------------------------------

def test_auto_approval_no_longer_needs_a_probe_on_any_candidate(scenario: tuple[Path, dict[str, Any]]) -> None:
    """No probe is an exam any more (ADR 0024 §4): an unmeasured table is activated like a measured one."""
    db, _result = scenario
    stored = rp.create_proposal(db)
    assert stored["status"] == "PROPOSAL"
    assert rp.auto_approve_blockers(db, stored) == []
    out = rp.maybe_auto_approve(db, stored)
    assert out["status"] == "APPROVED"
    active = reg.get_active_routing_table(db_path=db)
    assert active.version == stored["version_id"]
    assert active.candidates_for(RoutingTier.STANDARD) == tuple(stored["assignments"]["STANDARD"])
    # the chat hears about the table change however the proposal was made
    assert mn.notices_from_sync(db, {"proposal": stored, "auto_approval": out}) == ["TABLE_CHANGED"]
    summary = rp.auto_approval_summary(db)
    assert summary["enabled"] is True
    last = summary["last_auto_approval"]
    assert last["still_active"] and {c["tier"] for c in last["changes"]} == set(RoutingTier.__members__)
    # there was no table to restore, so the undo is to leave no active table at all
    assert last["undo_command"] == "agimaestro models deactivate"


def test_a_proposal_left_for_the_user_is_noticed(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    rp.set_auto_approve(db, False, decided_by="alice")
    stored = rp.create_proposal(db)
    auto = rp.maybe_auto_approve(db, stored)
    assert auto == {"status": "OFF"}
    assert mn.notices_from_sync(db, {"proposal": stored, "auto_approval": auto}) == ["PROPOSAL_WAITING"]
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)


def test_a_new_snapshot_or_engine_version_leaves_the_proposal_for_the_user(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    for ref in {ref for refs in stored["assignments"].values() for ref in refs}:
        _probe(db, ref)
    stored["evidence"]["engine_version"] = "0.0.0-other"
    assert any("another engine version" in blocker for blocker in rp.auto_approve_blockers(db, stored))
    stored["evidence"]["engine_version"] = rp.V2_ENGINE_VERSION
    _save(db, [m for m in MODELS if m.ref != "vibe:glm-5-3"], [r for r in ROWS if r.ref != "vibe:glm-5-3"], QUOTA)
    assert any("changed since the proposal was built" in blocker for blocker in rp.auto_approve_blockers(db, stored))


def test_auto_approval_blocks_a_candidate_that_is_no_longer_active(
        scenario: tuple[Path, dict[str, Any]], monkeypatch: pytest.MonkeyPatch) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    for ref in {ref for refs in stored["assignments"].values() for ref in refs}:
        _probe(db, ref)
    # The model becomes RESERVE in a newer snapshot. The engine would no longer propose it; the gate must refuse it
    # even when the stored proposal still names it (a snapshot can change between the two reads).
    _save(db, MODELS, [r if r.ref != "vibe:glm-5-3" else _reserve("vibe:glm-5-3") for r in ROWS], QUOTA)
    monkeypatch.setattr(rp, "build_v2_proposal", lambda *_a, **_k: stored)
    blockers = rp.auto_approve_blockers(db, stored)
    assert any("not ACTIVE in the latest discovery snapshot" in blocker for blocker in blockers)


def test_auto_approval_accepts_an_incomplete_gate_run(scenario: tuple[Path, dict[str, Any]],
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """An incomplete gate run is a measurement that stopped, not a model that may not work (ADR 0024 §4)."""
    db, _result = scenario
    stored = rp.create_proposal(db)
    _gates(monkeypatch, {**GATES, "vibe:glm-5-3": {**GATES["vibe:glm-5-3"], "complete": False}})
    monkeypatch.setattr(rp, "build_v2_proposal", lambda *_a, **_k: stored)
    assert rp.auto_approve_blockers(db, stored) == []


def test_auto_approval_blocks_a_table_that_does_not_validate(
        scenario: tuple[Path, dict[str, Any]], monkeypatch: pytest.MonkeyPatch) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    for ref in {ref for refs in stored["assignments"].values() for ref in refs}:
        _probe(db, ref)
    # CRITICAL holds only the STANDARD model's own line: the table cannot verify independently.
    broken = {**stored["assignments"], "CRITICAL": ["agy:gemini-4-hydrogen-high"],
              "CATASTROPHIC": ["agy:gemini-4-hydrogen-high"]}
    monkeypatch.setattr(rp, "build_v2_proposal", lambda *_a, **_k: {**stored, "assignments": broken})
    blockers = rp.auto_approve_blockers(db, {**stored, "assignments": broken})
    assert any("does not validate" in blocker for blocker in blockers)


def test_auto_approval_blocks_when_there_is_no_snapshot(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    with connect(db) as conn:
        conn.execute("DELETE FROM model_eligibility")
        conn.execute("DELETE FROM discovery_quota")
        conn.execute("DELETE FROM discovery_models")
        conn.execute("DELETE FROM discovery_backends")
        conn.execute("DELETE FROM discovery_snapshots")
        conn.commit()
    assert any("No discovery snapshot" in blocker for blocker in rp.auto_approve_blockers(db, stored))


def test_approval_requires_every_candidate_to_be_active_in_the_latest_snapshot(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    for ref in {ref for refs in stored["assignments"].values() for ref in refs}:
        _probe(db, ref)
    # A model that became RESERVE after the proposal was stored can no longer be activated, even though the agy
    # catalogue (which does not know about eligibility) still lists it.
    _save(db, MODELS, [r if r.ref != "vibe:glm-5-3" else _reserve("vibe:glm-5-3") for r in ROWS], QUOTA)
    with pytest.raises(rp.ProposalError, match="not ACTIVE in the latest discovery snapshot"):
        rp.approve_proposal(db, stored["version_id"], decided_by="alice")
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)


def test_restore_keeps_the_evidence_and_the_installation_host(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, result = scenario
    stored = rp.create_proposal(db)
    for ref in {ref for refs in stored["assignments"].values() for ref in refs}:
        _probe(db, ref)
    rp.approve_proposal(db, stored["version_id"], decided_by="alice")
    evidence = {"engine": "v2", "candidates": {"vibe:glm-5-3": {"family": "glm"}}}
    with connect(db) as conn:  # a pre-migration row: another host, approved, with its families
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES('RT-old', 'antigravity', 'SUPERSEDED', ?, ?, 't', 't', 'tester')",
            (json.dumps(result["assignments"]), json.dumps(evidence)),
        )
        conn.commit()
    out = rp.restore_version(db, "RT-old", decided_by="alice")
    with connect(db) as conn:
        row = conn.execute("SELECT host, status, evidence_json FROM routing_table_versions WHERE version_id=?",
                           (out["version_id"],)).fetchone()
    assert row["host"] == reg.current_host_app() and row["status"] == "ACTIVE"
    assert json.loads(row["evidence_json"]) == evidence  # the families survive the restore
    assert out["previous_active"] == stored["version_id"]
    assert reg.get_active_routing_table(db_path=db).version == out["version_id"]


def test_restore_refuses_a_table_that_was_never_approved(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, result = scenario
    with connect(db) as conn:  # a withdrawn proposal: SUPERSEDED but never decided
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at) "
            "VALUES('RT-never', ?, 'SUPERSEDED', ?, 't')",
            (reg.current_host_app(), json.dumps(result["assignments"])),
        )
        conn.commit()
    with pytest.raises(rp.ProposalError, match="never approved"):
        rp.restore_version(db, "RT-never", decided_by="alice")


# --- routing -----------------------------------------------------------------------------------------

def test_route_model_uses_the_first_candidate_and_reports_the_rest() -> None:
    table = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST", assignments=MappingProxyType({
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium", "vibe:glm-5-3"),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high", "vibe:glm-5-3"),
        RoutingTier.CRITICAL: ("agy:gemini-4-argon-medium", "vibe:glm-5-3"),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high", "vibe:glm-5-3"),
    }))
    decision = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=table)
    assert decision.selected_model.value == "gemini-4-hydrogen-high"
    assert decision.routing_tier is RoutingTier.STANDARD
    assert decision.alternatives == ("vibe:glm-5-3",)
    assert decision.to_dict()["alternatives"] == ["vibe:glm-5-3"]

    single = RoutingTable(host=reg.current_host_app(), version="v1", source="TEST", assignments=MappingProxyType({
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium",),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high",),
        RoutingTier.CRITICAL: ("agy:gemini-4-argon-medium",),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high",),
    }))
    decision = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=single)
    assert decision.selected_model.value == "gemini-4-hydrogen-high" and decision.alternatives == ()


# --- CLI ---------------------------------------------------------------------------------------------

def test_models_overview_prints_every_candidate_with_its_family(
        scenario: tuple[Path, dict[str, Any]], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    db, result = scenario
    # cli.main() pins the routing store for the process; restore it afterwards so later tests see their own store.
    monkeypatch.setattr(reg, "_configured_store", reg._configured_store)
    _active_row(db, result["assignments"], evidence=result["evidence"])
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "overview", "--no-models"])
    cli.main()
    out = capsys.readouterr().out
    assert "ROUTING TABLE" in out
    for tier, refs in result["assignments"].items():
        for ref in refs:
            assert ref in out, (tier, ref)
    assert "glm" in out and "gemini" in out
    # --json includes the lists
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "overview", "--no-models", "--json"])
    cli.main()
    data = json.loads(capsys.readouterr().out)
    assert data["routing_table"]["assignments"] == result["assignments"]
    assert [c["ref"] for c in data["routing_table"]["candidates"]["STANDARD"]] == result["assignments"]["STANDARD"]
    assert {c["family"] for c in data["routing_table"]["candidates"]["STANDARD"]} == {"gemini", "glm"}


def test_an_empty_critical_tier_does_not_raise_in_the_verifier_check() -> None:
    """An unvalidated table with an empty CRITICAL tuple must not raise IndexError (fail closed, no crash)."""
    table = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST", assignments=MappingProxyType({
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium",),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high",),
        RoutingTier.CRITICAL: (),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high",),
    }))
    decision = route_model(ModelRoutingRequest(task_type="ROUTINE_VERIFICATION",
                                                primary_model="gemini-4-hydrogen-high"),
                           routing_table=table)
    assert decision.selected_model.value == "gemini-4-hydrogen-high" and not decision.is_blocked


def test_a_mapping_as_a_tier_is_rejected() -> None:
    with pytest.raises(TypeError, match="not a mapping"):
        reg.tier_refs({"agy:gemini-4-hydrogen-high": 1})
    with pytest.raises(RoutingTableError, match="malformed"):
        reg.table_from_row(_row({**BASE, "STANDARD": {"agy:gemini-4-hydrogen-high": 1}}))


# --- the families of the latest discovery snapshot win ------------------------------------------------

def _refs_of(assignments: dict[str, Any]) -> set[str]:
    return {ref for refs in assignments.values() for ref in refs}


def _probe_every(db: Path, assignments: dict[str, Any]) -> None:
    for ref in _refs_of(assignments):
        _probe(db, ref)


def _snapshot_with_family(db: Path, ref: str, family: str) -> None:
    """A newer discovery snapshot in which ``ref`` reports another family (everything else is unchanged)."""
    _save(db, [m if m.ref != ref else replace(m, family=family) for m in MODELS], ROWS, QUOTA)


def _unknown_backend_row(db: Path) -> None:
    """An ACTIVE eligibility row of a backend this build does not know (a newer CLI reported it)."""
    with connect(db) as conn:
        snapshot_id = conn.execute("SELECT id FROM discovery_snapshots ORDER BY id DESC LIMIT 1").fetchone()["id"]
        conn.execute("INSERT INTO model_eligibility(snapshot_id, ref, state, reason, detail) "
                     "VALUES(?, 'nope:model', 'ACTIVE', NULL, '')", (snapshot_id,))
        conn.commit()


def test_approval_uses_the_families_of_the_latest_snapshot(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    _probe_every(db, stored["assignments"])
    # The backend now resolves the Vibe alias as an unknown family. The stored evidence still says "glm", so the
    # approval must not trust it: with the snapshot's family the alias is denied by the hard policy.
    _snapshot_with_family(db, "vibe:glm-5-3", "unknown")
    with pytest.raises(rp.ProposalError, match="resolves other families"):
        rp.approve_proposal(db, stored["version_id"], decided_by="alice")
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)


def test_auto_approval_blocks_a_family_the_latest_snapshot_resolves_differently(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    _probe_every(db, stored["assignments"])
    assert rp.auto_approve_blockers(db, stored) == []
    # The backend now resolves the alias as another allowed family. The assignments do not change, but the stored
    # evidence records the old family: approval rejects the table, so automatic approval must not accept it.
    _snapshot_with_family(db, "vibe:glm-5-3", "mistral")
    blockers = rp.auto_approve_blockers(db, stored)
    assert any("vibe:glm-5-3" in blocker and "mistral" in blocker for blocker in blockers)
    with pytest.raises(rp.ProposalError, match="resolves other families"):
        rp.approve_proposal(db, stored["version_id"], decided_by="alice")


def test_approval_blocks_a_candidate_missing_from_the_latest_snapshot(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    _probe_every(db, stored["assignments"])
    # The alias disappears from the snapshot: the stored table can no longer be verified against it.
    _save(db, [m for m in MODELS if m.ref != "vibe:glm-5-3"], [r for r in ROWS if r.ref != "vibe:glm-5-3"], QUOTA)
    with pytest.raises(rp.ProposalError, match="missing from the latest discovery snapshot"):
        rp.approve_proposal(db, stored["version_id"], decided_by="alice")
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)


def test_restore_uses_the_families_of_the_latest_snapshot(scenario: tuple[Path, dict[str, Any]]) -> None:
    db, result = scenario
    evidence = {"engine": "v2", "candidates": {"vibe:glm-5-3": {"family": "glm"}}}
    with connect(db) as conn:  # an approved table of an earlier snapshot, now SUPERSEDED
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES('RT-old', ?, 'SUPERSEDED', ?, ?, 't', 't', 'tester')",
            (reg.current_host_app(), json.dumps(result["assignments"]), json.dumps(evidence)),
        )
        conn.commit()
    _snapshot_with_family(db, "vibe:glm-5-3", "unknown")
    with pytest.raises(rp.ProposalError, match="resolves other families"):
        rp.restore_version(db, "RT-old", decided_by="alice")


def test_an_approved_vibe_alias_is_dispatchable_with_the_family_the_table_recorded(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assignments = {**BASE, "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"],
                   "CRITICAL": ["agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"],
                   "CATASTROPHIC": ["agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"]}
    _active_row(db, assignments, evidence={"engine": "v2",
                                           "candidates": {"vibe:zai-glm-5-3-flash": {"family": "glm"}}})
    # The slug prefix says nothing about the alias; the family the table recorded is what the policy sees.
    assert reg.is_approved_model("vibe:zai-glm-5-3-flash", db_path=db)
    assert reg.was_ever_approved_model("vibe:zai-glm-5-3-flash", db_path=db)
    # Without the recorded family the alias is unknown, so nothing approves it.
    _active_row(db, assignments, evidence={})
    assert not reg.is_approved_model("vibe:zai-glm-5-3-flash", db_path=db)


def test_a_historical_row_with_an_explicit_unknown_family_is_not_approved(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assignments = {**BASE, "STANDARD": ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]}
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES('RT-old', ?, 'SUPERSEDED', ?, ?, 't', 't', 'tester')",
            (reg.current_host_app(), json.dumps(assignments),
             json.dumps({"engine": "v2", "candidates": {"agy:gemini-4-neon-high": {"family": "unknown"}}})),
        )
        conn.commit()
    # The slug prefix guesses "gemini", but the row recorded an unknown family: the history fails closed.
    assert not reg.was_ever_approved_model("agy:gemini-4-neon-high", db_path=db)
    with connect(db) as conn:  # the same row with the family the slug prefix guesses is approved
        conn.execute("UPDATE routing_table_versions SET evidence_json=? WHERE version_id='RT-old'",
                     (json.dumps({"engine": "v2",
                                  "candidates": {"agy:gemini-4-neon-high": {"family": "gemini"}}}),))
        conn.commit()
    assert reg.was_ever_approved_model("agy:gemini-4-neon-high", db_path=db)


def test_validation_uses_the_families_the_table_carries() -> None:
    assignments = {
        RoutingTier.ENTRY: ("agy:gemini-4-hydrogen-medium",),
        RoutingTier.STANDARD: ("agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"),
        RoutingTier.CRITICAL: ("agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"),
        RoutingTier.CATASTROPHIC: ("agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"),
    }
    carried = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST",
                           assignments=MappingProxyType(assignments),
                           families={"vibe:zai-glm-5-3-flash": "glm"})
    reg.validate_routing_table(carried)  # no second argument: the table's own families decide
    unknown = RoutingTable(host=reg.current_host_app(), version="v2", source="TEST",
                           assignments=MappingProxyType(assignments),
                           families={"vibe:zai-glm-5-3-flash": "unknown"})
    with pytest.raises(RoutingTableError, match="not allowed"):
        reg.validate_routing_table(unknown)


def test_an_unknown_backend_eligibility_row_does_not_crash_approval(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    _probe_every(db, stored["assignments"])
    _unknown_backend_row(db)
    assert rp.approve_proposal(db, stored["version_id"], decided_by="alice")["status"] == "ACTIVE"


def test_an_unknown_backend_eligibility_row_does_not_crash_auto_approval(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, _result = scenario
    stored = rp.create_proposal(db)
    _probe_every(db, stored["assignments"])
    _unknown_backend_row(db)
    assert rp.auto_approve_blockers(db, stored) == []


@pytest.mark.parametrize("family", [None, "", "   ", 5, "unknown", "*"])
def test_evidence_families_keeps_an_explicit_unknown_family(family: Any) -> None:
    evidence = {"candidates": {"vibe:zai-glm-5-3-flash": {"family": family},
                               "agy:gemini-4-hydrogen-high": {"index": 61.0}}}
    # An explicit family is recorded even when it is invalid: it becomes the unknown family, never a slug guess.
    assert reg.evidence_families(evidence) == {"vibe:zai-glm-5-3-flash": "unknown"}
    # v1 evidence has no "family" key at all: nothing is recorded and the slug prefix decides.
    assert reg.evidence_families({"candidates": {"agy:gemini-4-hydrogen-high": {"index": 61.0}}}) == {}


def test_a_manual_proposal_keeps_the_families_of_the_active_table(
        scenario: tuple[Path, dict[str, Any]]) -> None:
    db, result = scenario
    _active_row(db, result["assignments"], evidence=result["evidence"])
    listing = "\n".join(f"{slug}\t{slug}" for slug in
                        ("gemini-4-neon-high", "gemini-4-hydrogen-high", "gemini-4-argon-high"))
    cat.sync_catalog(db, listing=listing)
    _probe_every(db, result["assignments"])
    out = rp.create_manual_proposal(db, {"ENTRY": "agy:gemini-4-neon-high"}, note="bench: neon is enough")
    with connect(db) as conn:
        row = conn.execute("SELECT evidence_json FROM routing_table_versions WHERE version_id=?",
                           (out["version_id"],)).fetchone()
    assert json.loads(row["evidence_json"])["candidates"]["vibe:glm-5-3"] == {"family": "glm"}
    # the untouched alias still validates, so the table can be approved
    rp.approve_proposal(db, out["version_id"], decided_by="alice")
    assert reg.get_active_routing_table(db_path=db).family_of("vibe:glm-5-3") == "glm"


# --- the sync proposes from the eligibility its own measurements produce (ADR 0011 §6) -----------------

def _unmeasured_rows(models: list[ModelInfo]) -> list[EligibilityRow]:
    """What `setup` stores before the measurement: every model EXCLUDED, reason UNMEASURED."""
    return [EligibilityRow(ref=model.ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.UNMEASURED,
                           detail="the two-call quality gate has not passed yet") for model in models]


def _sync_fakes(monkeypatch: pytest.MonkeyPatch, gates: dict[str, dict[str, Any]],
                probed: list[str]) -> None:
    """The fakes a sync needs: no `agy models`, no probe call, no gate call, and the gate data injected.

    ``probed`` are the models the fake probe run records a PASSED probe for, which is what the gate plan and the
    automatic approval read.
    """
    from agi_maestro import model_benchmarks as mb

    def fake_probe(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        for ref in probed:
            _probe(db_path, ref)
        return {"suite_version": mp.SUITE_VERSION, "results": [], "skipped": [], "parallel_lanes": 1}

    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog",
                        lambda *args, **kwargs: {"backend": "agy", "status": "UNCHANGED"})
    monkeypatch.setattr(mp, "probe_models", fake_probe)
    monkeypatch.setattr(mb, "run_measurements",
                        lambda *args, **kwargs: {"measured": {}, "deferred": [], "summary": {}})
    _gates(monkeypatch, gates)


SYNC_MEASURED = ["agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high", "agy:gemini-4-argon-high", "vibe:glm-5-3"]


def test_a_sync_proposes_from_the_eligibility_its_own_measurements_produce(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The snapshot a sync starts from says UNMEASURED for every model: the proposal must read the run's results.

    Without the recompute the proposal is UNRESOLVED ("No candidate reaches the find gate floor") although four
    models passed their probe and gate, which is the fresh-install failure of 2026-12-20.
    """
    from agi_maestro import model_ops

    db = _db(tmp_path)
    _save(db, MODELS, _unmeasured_rows(MODELS), QUOTA, plans={"codex": "free"})
    _sync_fakes(monkeypatch, GATES, SYNC_MEASURED)
    rp.set_auto_approve(db, False, decided_by="tester")

    result = model_ops.sync_document(db, probe=True, measure=True, propose=True)

    assert result["proposal"]["status"] == "PROPOSAL", result["proposal"]
    assert result["eligibility"]["active"] == 4  # the four ACTIVE models, not the RESERVE one
    # No exam decides the ranking: no model publishes an index here, so cost decides inside the band.
    assert result["proposal"]["assignments"]["STANDARD"] == [
        "vibe:glm-5-3", "agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high", "agy:gemini-4-argon-high"]
    assert result["auto_approval"] == {"status": "OFF"}
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)


def test_a_sync_with_auto_approval_activates_the_table_it_just_measured(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Automatic approval is on by default: the same sync ends with an ACTIVE table, not a waiting proposal."""
    from agi_maestro import model_ops

    db = _db(tmp_path)
    _save(db, MODELS, _unmeasured_rows(MODELS), QUOTA, plans={"codex": "free"})
    _sync_fakes(monkeypatch, GATES, SYNC_MEASURED)

    result = model_ops.sync_document(db, probe=True, measure=True, propose=True)

    assert result["proposal"]["status"] == "PROPOSAL", result["proposal"]
    assert result["auto_approval"]["status"] == "APPROVED", result["auto_approval"]
    active = reg.get_active_routing_table(db_path=db)
    assert active.version == result["proposal"]["version_id"]
    assert active.candidates_for(RoutingTier.STANDARD) == tuple(result["proposal"]["assignments"]["STANDARD"])


def test_a_propose_refreshes_the_eligibility_its_own_measurements_produce(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`models propose` alone, after `models probe` + `models measure`, must include the models just measured.

    The proposal reads the ACTIVE rows of the latest discovery snapshot, and that snapshot still says UNMEASURED
    for every model because only a sync recomputed the table: the command would leave the measured models out
    (the reason `cli._models_sync` refreshes before its own proposal). So `models propose` recomputes the table
    from the snapshot's own facts first — no agent CLI runs, no quota — and the document says what it read.
    """
    from agi_maestro import model_ops

    db = _db(tmp_path)
    _save(db, MODELS, _unmeasured_rows(MODELS), QUOTA, plans={"codex": "free"})
    _gates(monkeypatch, GATES)
    for ref in SYNC_MEASURED:
        _probe(db, ref)
    rp.set_auto_approve(db, False, decided_by="tester")
    assert {row.state for row in discovery.latest_snapshot(db).eligibility} == {Eligibility.EXCLUDED}
    # The premise of the bug: a proposal built from that stale snapshot finds no candidate at all, and its answer
    # stays UNRESOLVED because it never promised a table it cannot verify.
    assert rp.create_proposal(db)["status"] == "UNRESOLVED"

    result = model_ops.propose_document(db)

    assert result["status"] == "PROPOSAL", result
    assert result["eligibility"]["active"] == 4  # the four ACTIVE models, not the RESERVE one
    assert discovery.latest_snapshot(db).taken_at == result["eligibility"]["snapshot_taken_at"]
    assert result["assignments"]["STANDARD"] == [
        "vibe:glm-5-3", "agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high", "agy:gemini-4-argon-high"]
    assert result["auto_approval"] == {"status": "OFF"}


def test_a_propose_without_a_snapshot_refreshes_nothing_and_still_answers(tmp_path: Path) -> None:
    """Without a discovery snapshot there is nothing to refresh: the command's own NO_SNAPSHOT answer stands."""
    from agi_maestro import model_ops

    db = _db(tmp_path)

    result = model_ops.propose_document(db)

    assert result["status"] == "NO_SNAPSHOT"
    assert "eligibility" not in result
    assert discovery.latest_snapshot(db) is None


def test_the_eligibility_recompute_asks_no_backend_and_keeps_the_snapshot_facts(tmp_path: Path) -> None:
    """The recompute writes a new snapshot from the latest one's own facts: no CLI runs, no quota sample repeats."""
    db = _db(tmp_path)
    _save(db, MODELS, _unmeasured_rows(MODELS), QUOTA)
    before = discovery.latest_snapshot(db)
    assert before is not None
    with connect(db) as conn:
        samples = conn.execute("SELECT COUNT(*) AS n FROM quota_samples").fetchone()["n"]

    refreshed = discovery.refresh_eligibility(db)

    assert refreshed is not None
    assert refreshed.models == before.models and refreshed.quota == before.quota
    assert refreshed.discoveries == before.discoveries
    assert refreshed.taken_at != before.taken_at
    # The stale rows become what the rules say today: every model ACTIVE without an exam (ADR 0024 §4).
    assert {row.state for row in refreshed.eligibility} == {Eligibility.ACTIVE}
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM quota_samples").fetchone()["n"] == samples
    assert discovery.latest_snapshot(db).taken_at == refreshed.taken_at


def test_the_eligibility_recompute_without_a_snapshot_invents_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert discovery.refresh_eligibility(db) is None
    assert discovery.latest_snapshot(db) is None


# --- speed is part of the ranking (ADR 0011 §9) --------------------------------------------------------

def _timed_gate(find: float | None, verify: float | None, tokens: int | None,
                latency: float | None) -> dict[str, Any]:
    """A gate measurement with a median latency (``None``: the model has no latency data)."""
    return {**_gate(find, verify, tokens), "latency_median": latency}


def test_a_slow_candidate_is_ranked_behind_a_faster_one_whatever_it_costs(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A free local model that needs ten minutes per call is not the first choice of a tier (ADR 0011 §9)."""
    models = [_model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
              _model("ollama:qwen4-35b-a3b-uncensored-iq3_s", "qwen", pool="Local")]
    gates = {"vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 9000, 21.0),
             "ollama:qwen4-35b-a3b-uncensored-iq3_s": _timed_gate(1.0, 1.0, 1000, 650.0)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)

    # The local model is the cheapest by tokens per call, but it is 31x slower than the fastest candidate.
    assert result["assignments"]["STANDARD"] == ["vibe:deepseek-v4-flash",
                                                 "ollama:qwen4-35b-a3b-uncensored-iq3_s"]
    assert result["assignments"]["CATASTROPHIC"] == ["vibe:deepseek-v4-flash",
                                                     "ollama:qwen4-35b-a3b-uncensored-iq3_s"]


def test_the_fresh_install_ranks_the_fast_cloud_models_before_the_slow_local_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The owner's four measured models: deepseek (21 s), neon (120 s), hydrogen-xhigh (230 s), qwen (650 s).

    All four pass the two-call gate with accuracy 1.0 and none has a published index, so the band and the quality tie
    and speed decides first: only deepseek is within 3x of the fastest, so it leads every tier. The other three are
    all slow, and among them cost decides: the local model reports no token telemetry, so it is the most expensive by
    tokens per call as well as the slowest.
    """
    models = [_model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
              _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-xhigh", "gemini", pool="Gemini Models"),
              _model("ollama:qwen4-35b-a3b-uncensored-iq3_s", "qwen", pool="Local")]
    gates = {"vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 9000, 21.0),
             "gemini-4-neon-high": _timed_gate(1.0, 1.0, 28000, 120.0),
             "gemini-4-hydrogen-xhigh": _timed_gate(1.0, 1.0, 31000, 230.0),
             "ollama:qwen4-35b-a3b-uncensored-iq3_s": _timed_gate(1.0, 1.0, None, 650.0)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)

    expected = ["vibe:deepseek-v4-flash", "agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-xhigh",
                "ollama:qwen4-35b-a3b-uncensored-iq3_s"]
    for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"):
        assert result["assignments"][tier] == expected, tier


def test_the_slow_threshold_is_three_times_the_fastest_candidate(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exactly ``SLOW_LATENCY_FACTOR`` times the fastest is not slow; just over it is."""
    models = [_model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    rows = [_active(m.ref) for m in models]

    def build(name: str, slow_latency: float) -> dict[str, Any]:
        gates = {"vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 30000, 10.0),
                 "vibe:glm-5-3": _timed_gate(1.0, 1.0, 1000, slow_latency)}
        _db_path, result = _build(tmp_path / name, monkeypatch, models=models, rows=rows, gates=gates)
        return result["assignments"]["STANDARD"]

    assert rp.SLOW_LATENCY_FACTOR == 3.0
    # at the threshold the cheaper model still wins; one second over it, the faster one does
    assert build("at", 30.0) == ["vibe:glm-5-3", "vibe:deepseek-v4-flash"]
    assert build("over", 31.0) == ["vibe:deepseek-v4-flash", "vibe:glm-5-3"]


def test_a_candidate_without_latency_data_is_not_penalized(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No measurement is not evidence of slowness: a model without latency data keeps its place by cost."""
    models = [_model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    gates = {"vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 30000, 21.0),
             "vibe:glm-5-3": _timed_gate(1.0, 1.0, 1000, None)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)

    assert result["assignments"]["STANDARD"] == ["vibe:glm-5-3", "vibe:deepseek-v4-flash"]


def test_equal_speed_candidates_keep_todays_order(
        scenario: tuple[Path, dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """With the same latency everywhere the ranking is exactly what it was: band, quality, cost, ref."""
    _db, before = scenario
    gates = {key: {**value, "latency_median": 10.0} for key, value in GATES.items()}
    _db_path, after = _build(tmp_path / "equal", monkeypatch, models=MODELS, rows=ROWS, gates=gates,
                             published=PUBLISHED, quota=QUOTA)

    assert after["assignments"] == before["assignments"]


def test_the_rationale_names_the_median_latency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The latency the ranking used is in the rationale and in the evidence, so a change can be explained."""
    models = [_model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
              _model("ollama:qwen4-35b-a3b-uncensored-iq3_s", "qwen", pool="Local")]
    gates = {"vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 9000, 21.0),
             "ollama:qwen4-35b-a3b-uncensored-iq3_s": _timed_gate(1.0, 1.0, 1000, 650.0)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates)

    entry = next(entry for entry in result["rationale"] if entry["tier"] == "STANDARD")
    first = entry["candidates"][0]
    assert first["ref"] == "vibe:deepseek-v4-flash" and first["latency_seconds"] == 21.0
    assert "21 s/call" in entry["reason"]
    assert result["evidence"]["candidates"]["vibe:deepseek-v4-flash"]["latency_seconds"] == 21.0
    # a model without latency data says so instead of claiming a number
    qwen = next(c for c in entry["candidates"] if c["ref"].startswith("ollama:"))
    assert qwen["latency_seconds"] == 650.0


# --- the published index ranks lines; our own measurement picks the effort (2026-12-21) ----------------

# The owner's measured set: every model passed the two-call gate with accuracy 1.0, and the published index is what
# the program read on the leaderboard (one value per model line, at the line's top effort).
OWNER_MODELS = [
    _model("vibe:deepseek-v4-flash", "deepseek", pool="Vibe"),
    _model("agy:gemini-4-neon-medium", "gemini", pool="Gemini Models"),
    _model("agy:claude-opus-5-5-high", "claude", pool="Claude Models"),
    _model("agy:claude-sonnet-5-5-high", "claude", pool="Claude Models"),
    _model("agy:gemini-4-carbon-high", "gemini", pool="Gemini Models"),
    _model("ollama:qwen4-35b-a3b-uncensored-iq3_s", "qwen", pool="Local"),
]
OWNER_GATES = {
    "vibe:deepseek-v4-flash": _timed_gate(1.0, 1.0, 9000, 21.0),
    "gemini-4-neon-medium": _timed_gate(1.0, 1.0, 28000, 56.0),
    "claude-opus-5-5-high": _timed_gate(1.0, 1.0, 24000, 23.0),
    "claude-sonnet-5-5-high": _timed_gate(1.0, 1.0, 22000, 22.0),
    "gemini-4-carbon-high": _timed_gate(1.0, 1.0, 31000, 343.0),
    "ollama:qwen4-35b-a3b-uncensored-iq3_s": _timed_gate(1.0, 1.0, None, 581.0),
}
# What the leaderboard publishes for those lines: Neon 59, Opus 55, Carbon 55, Sonnet 52, DeepSeek 38.
OWNER_PUBLISHED = {"gemini-4-neon-xhigh": 59.0, "claude-opus-5-5-max": 55.0, "gemini-4-carbon-high": 55.0,
                   "claude-sonnet-5-5-max": 52.0, "deepseek-v4-flash-max": 38.0}


def test_the_published_index_ranks_the_lines_and_our_gate_picks_the_effort(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The owner's measured set: the critical tiers start with the best published line, never with DeepSeek (38)."""
    _db_path, result = _build(tmp_path, monkeypatch, models=OWNER_MODELS,
                              rows=[_active(m.ref) for m in OWNER_MODELS], gates=OWNER_GATES,
                              published=OWNER_PUBLISHED)
    assert result is not None and result["status"] == "PROPOSAL", result

    for tier in ("CRITICAL", "CATASTROPHIC"):
        entry = next(e for e in result["rationale"] if e["tier"] == tier)
        first = entry["candidates"][0]
        assert first["ref"] == result["assignments"][tier][0], tier
        assert first["band"] == 0, (tier, entry)
        assert first["index"] == 59.0, (tier, first)  # Gemini 4 Neon, the best published line
        assert first["ref"] != "vibe:deepseek-v4-flash", tier
        # The effort the line is served at is our own measurement's choice, and its index is the line's value.
        assert first["index_level"] == "line", (tier, first)
        assert "line-level" in entry["reason"], entry["reason"]

    # DeepSeek publishes 38: below the critical band, so it is never the first candidate there.
    deepseek = result["evidence"]["candidates"]["vibe:deepseek-v4-flash"]
    assert deepseek["index"] == 38.0 and deepseek["index_level"] == "line"
    for tier in ("CRITICAL", "CATASTROPHIC"):
        assert result["assignments"][tier][0] != "vibe:deepseek-v4-flash", tier

    # The standard tier's tolerance (4 points) reaches the 55 lines, and the entry tier's (10) reaches 52 as well.
    standard = next(e for e in result["rationale"] if e["tier"] == "STANDARD")
    assert standard["candidates"][0]["band"] == 0 and standard["candidates"][0]["index"] >= 55.0
    entry_tier = next(e for e in result["rationale"] if e["tier"] == "ENTRY")
    assert entry_tier["candidates"][0]["band"] == 0 and entry_tier["candidates"][0]["index"] >= 52.0


def test_an_effort_with_its_own_published_value_keeps_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A line whose effort is published is ranked by that effort's own number, not by the line's best one."""
    models = [_model("agy:gemini-4-neon-medium", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models")]
    gates = {"gemini-4-neon-medium": _timed_gate(1.0, 1.0, 28000, 56.0),
             "gemini-4-neon-high": _timed_gate(1.0, 1.0, 28000, 56.0)}
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates=gates, published={"gemini-4-neon-high": 59.0, "gemini-4-neon-medium": 55.0})
    assert result is not None
    candidates = {c["ref"]: c for c in next(e for e in result["rationale"] if e["tier"] == "STANDARD")["candidates"]}
    assert candidates["agy:gemini-4-neon-high"]["index"] == 59.0
    assert candidates["agy:gemini-4-neon-high"]["index_level"] == "effort"
    assert candidates["agy:gemini-4-neon-medium"]["index"] == 55.0
    assert candidates["agy:gemini-4-neon-medium"]["index_level"] == "effort"


# --- the quota spillover (ADR 0023 §1) ----------------------------------------------------------------

SPILLOVER_MODELS = [
    _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-argon-high", "gemini", pool="Gemini 4 Argon"),
    _model("vibe:glm-5-3", "glm", pool="Vibe"),
    _model("claude:opus", "claude", pool="claude"),
]
SPILLOVER_GATES = {
    "gemini-4-neon-high": _gate(0.97, 0.95, 28000),
    "gemini-4-argon-high": _gate(0.96, 0.958, 31000),
    "vibe:glm-5-3": _gate(0.90, 0.92, 12000),
    "claude:opus": _gate(0.99, 0.99, 9000),
}
# Claude publishes the best index and spends the fewest tokens: without a rule it would be first everywhere.
SPILLOVER_PUBLISHED = {"opus": 70.0, "gemini-4-neon-high": 62.0, "gemini-4-argon-high": 60.0}
SPILLOVER_QUOTA = [
    ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, source="agy /usage")),
    ("agy", QuotaReading(pool="Gemini 4 Argon", percent_left=70.0, source="agy /usage")),
    ("vibe", QuotaReading(pool="Vibe", percent_left=90.0, source="vibe")),
]


@pytest.fixture()
def spillover_scenario(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    _db_path, result = _build(
        tmp_path, monkeypatch, models=SPILLOVER_MODELS, rows=[_active(m.ref) for m in SPILLOVER_MODELS],
        gates=SPILLOVER_GATES, published=SPILLOVER_PUBLISHED, quota=SPILLOVER_QUOTA,
    )
    assert result is not None and result["status"] == "PROPOSAL", result
    return result


def _tier(result: dict[str, Any], name: str) -> dict[str, Any]:
    return next(entry for entry in result["rationale"] if entry["tier"] == name)


def test_the_spillover_is_ranked_normally_in_the_critical_and_catastrophic_tiers(
    spillover_scenario: dict[str, Any],
) -> None:
    """The Claude subscription takes the top tiers: it is the first candidate there when it measures best."""
    for tier in ("CRITICAL", "CATASTROPHIC"):
        assert spillover_scenario["assignments"][tier][0] == "claude:opus", tier
        entry = _tier(spillover_scenario, tier)
        assert entry["spillover"] is None, tier
        assert [c["ref"] for c in entry["candidates"] if c["spillover"]] == [], tier


def test_the_spillover_sits_directly_after_the_first_candidate_in_the_entry_and_standard_tiers(
    spillover_scenario: dict[str, Any],
) -> None:
    for tier in ("ENTRY", "STANDARD"):
        assignment = spillover_scenario["assignments"][tier]
        assert assignment[1] == "claude:opus", (tier, assignment)
        assert assignment[0] != "claude:opus", (tier, assignment)
        entry = _tier(spillover_scenario, tier)
        assert entry["spillover"] == "claude:opus", tier
        marked = [c["ref"] for c in entry["candidates"] if c["spillover"]]
        assert marked == ["claude:opus"], (tier, entry["candidates"])
        assert "spillover" in entry["reason"], entry["reason"]


def test_the_spillover_is_recorded_in_the_evidence(spillover_scenario: dict[str, Any]) -> None:
    assert spillover_scenario["evidence"]["spillover"] == {"ENTRY": "claude:opus", "STANDARD": "claude:opus"}


def test_without_the_setting_no_candidate_is_marked_as_a_spillover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``[policy] spillover_backends = []`` puts the claude candidate back where the ranking puts it."""
    from agi_maestro import paths

    monkeypatch.setattr(paths, "load_config", lambda *a, **k: {"policy": {"spillover_backends": []}})
    _db_path, result = _build(
        tmp_path, monkeypatch, models=SPILLOVER_MODELS, rows=[_active(m.ref) for m in SPILLOVER_MODELS],
        gates=SPILLOVER_GATES, published=SPILLOVER_PUBLISHED, quota=SPILLOVER_QUOTA,
    )
    assert result is not None and result["status"] == "PROPOSAL", result
    for tier in ("ENTRY", "STANDARD"):
        assert result["assignments"][tier][0] == "claude:opus", tier
        assert _tier(result, tier)["spillover"] is None, tier
        assert [c["ref"] for c in _tier(result, tier)["candidates"] if c["spillover"]] == [], tier
    assert result["evidence"]["spillover"] == {}


# --- no exam gating the table (ADR 0024 §4, §5) -------------------------------------------------------


def _dispatch(db: Path, ref: str, statuses: list[str], *, kind: str = "audit",
              observed: str | None = None) -> None:
    """Record real work for a ref: one ``model_dispatches`` row per status, as the dispatcher writes them."""
    _, _, slug = ref.partition(":")
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with connect(db) as conn:
        for status in statuses:
            conn.execute(
                "INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model, observed_model, "
                "routing_policy_version, dispatch_status, budget_kind, created_at) "
                "VALUES(?, 'PRIMARY_AUDIT', 'NORMAL', ?, ?, 'v2', ?, ?, ?)",
                (f"d-{uuid.uuid4().hex}", ref, observed or slug, status, kind, created),
            )
        conn.commit()


def test_an_unmeasured_model_with_a_published_index_enters_the_table_and_leads_a_weaker_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No probe, no gate run, no active table: the snapshot and the published index are enough (ADR 0024 §4)."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-carbon-high", "gemini", pool="Gemini Models")]
    _db_path, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models],
                              gates={}, published={"gemini-4-neon-high": 59.0, "gemini-4-carbon-high": 45.0})

    assert result is not None and result["status"] == "PROPOSAL", result
    assert result["evidence"]["not_comparable"] == {}  # nothing waits for a measurement
    every = [ref for refs in result["assignments"].values() for ref in refs]
    assert every.count("agy:gemini-4-neon-high") == len(RoutingTier)
    assert every.count("agy:gemini-4-carbon-high") == len(RoutingTier)
    # The better published line leads every tier, measured or not.
    for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"):
        assert result["assignments"][tier][0] == "agy:gemini-4-neon-high", tier
    candidates = result["evidence"]["candidates"]
    assert candidates["agy:gemini-4-neon-high"]["index"] == 59.0
    assert candidates["agy:gemini-4-carbon-high"]["index"] == 45.0
    assert candidates["agy:gemini-4-neon-high"]["success_rate"] is None  # no real work yet, and that is no exam


def test_a_broken_model_is_last_in_every_tier_although_its_index_is_the_highest(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Three failures in the last five real dispatches put a model behind every other one (ADR 0024 §4)."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
              _model("vibe:glm-5-3", "glm", pool="Vibe")]
    db, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models], gates={},
                        published={"gemini-4-neon-high": 72.0, "gemini-4-argon-high": 60.0})
    assert result["status"] == "PROPOSAL", result
    _dispatch(db, "agy:gemini-4-neon-high", ["FAILED", "FAILED", "FAILED"], kind="verification")

    facts = rp._facts_bundle(db, reg.current_host_app())["facts"]
    assert facts["agy:gemini-4-neon-high"]["broken"] is True
    assert facts["agy:gemini-4-neon-high"]["outcome"]["verification"]["failures"] == 3
    assert facts["agy:gemini-4-argon-high"]["broken"] is False

    rebuilt = rp.build_v2_proposal(db)
    assert rebuilt["status"] == "PROPOSAL", rebuilt
    for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"):
        assignment = rebuilt["assignments"][tier]
        assert assignment[-1] == "agy:gemini-4-neon-high", (tier, assignment)
        # Its published index is the highest of the three; the broken flag is what decides instead.
        assert rebuilt["evidence"]["candidates"]["agy:gemini-4-neon-high"]["index"] == 72.0
        assert rebuilt["evidence"]["candidates"]["agy:gemini-4-neon-high"]["broken"] is True
    first = next(e for e in rebuilt["rationale"] if e["tier"] == "ENTRY")["candidates"][0]
    assert first["ref"] != "agy:gemini-4-neon-high"


def test_between_two_models_of_one_band_the_better_success_rate_is_first(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Inside a band the real-work success rate decides, before the published index (ADR 0024 §5)."""
    models = [_model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models")]
    db, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models], gates={},
                        published={"gemini-4-neon-high": 59.0, "gemini-4-hydrogen-high": 58.0})
    assert result["status"] == "PROPOSAL", result
    _dispatch(db, "agy:gemini-4-hydrogen-high", ["OK", "OK", "OK", "OK", "OK"])
    _dispatch(db, "agy:gemini-4-neon-high", ["OK", "FAILED", "FAILED"])

    rebuilt = rp.build_v2_proposal(db)
    assert rebuilt["status"] == "PROPOSAL", rebuilt
    facts = rp._facts_bundle(db, reg.current_host_app())["facts"]
    better = facts["agy:gemini-4-hydrogen-high"]["success_rate"]
    weaker = facts["agy:gemini-4-neon-high"]["success_rate"]
    assert better > weaker
    # Both are in band 0 of ENTRY and STANDARD, and Neon publishes the better index: the success rate still leads.
    entry = next(e for e in rebuilt["rationale"] if e["tier"] == "ENTRY")["candidates"]
    assert {c["band"] for c in entry} == {0}
    assert next(c for c in entry if c["ref"] == "agy:gemini-4-neon-high")["index"] > 58.0
    assert rebuilt["assignments"]["ENTRY"] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]
    assert rebuilt["assignments"]["STANDARD"] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]


def test_below_the_band_good_easy_work_does_not_lead_a_much_stronger_model(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Band 1 is wide, so the published index decides there before the success rate (ADR 0024 §5)."""
    models = [_model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
              _model("agy:gemini-4-helium-high", "gemini", pool="Gemini Models")]
    db, result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models], gates={},
                        published={"gemini-4-argon-high": 65.0, "gemini-4-neon-high": 59.0,
                                   "gemini-4-helium-high": 20.0})
    assert result["status"] == "PROPOSAL", result
    _dispatch(db, "agy:gemini-4-helium-high", ["OK"] * 10)

    rebuilt = rp.build_v2_proposal(db)
    facts = rp._facts_bundle(db, reg.current_host_app())["facts"]
    assert facts["agy:gemini-4-helium-high"]["success_rate"] > 0.8  # better than the prior of the untried Neon
    assert rebuilt["assignments"]["CATASTROPHIC"] == [
        "agy:gemini-4-argon-high", "agy:gemini-4-neon-high", "agy:gemini-4-helium-high"]


def test_the_work_of_an_older_model_does_not_count_for_the_one_an_alias_calls_now(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``claude:opus`` failed as Opus 5.5 and calls Opus 5.6 now: the new model starts clean (ADR 0024 §1)."""
    from agi_maestro import model_identity

    models = [_model("claude:opus", "claude", pool="Claude"),
              _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models")]
    db, _result = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models], gates={})
    _dispatch(db, "claude:opus", ["FAILED"] * 3, observed="claude-opus-5-5")
    monkeypatch.setattr(model_identity, "current", lambda _db: {"claude:opus": "claude-opus-5-5"})
    assert rp._facts_bundle(db, reg.current_host_app())["facts"]["claude:opus"]["broken"] is True

    monkeypatch.setattr(model_identity, "current", lambda _db: {"claude:opus": "claude-opus-5-6"})
    fact = rp._facts_bundle(db, reg.current_host_app())["facts"]["claude:opus"]
    assert fact["broken"] is False and fact["success_rate"] is None and fact["outcome"] == {}


def test_a_first_install_with_no_measurement_at_all_gets_a_complete_table(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The fresh install of 2026-12-20 measured four models and built nothing; with no exam it builds a table."""
    _db_path, result = _build(tmp_path, monkeypatch, models=MODELS, rows=ROWS, gates={}, quota=QUOTA)

    assert result is not None and result["status"] == "PROPOSAL", result
    for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"):
        assert result["assignments"][tier], tier
    assert set(_refs_of(result["assignments"])) == {
        "agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high", "agy:gemini-4-argon-high", "vibe:glm-5-3"}
    assert result["evidence"]["not_comparable"] == {}
    assert all(fact["success_rate"] is None for fact in result["evidence"]["candidates"].values())
    # The table the snapshot yields validates, which is what makes it a usable first table.
    reg.validate_routing_table(reg.table_from_row(_row(result["assignments"], status="PROPOSED")),
                               reg.evidence_families(result["evidence"]))


def test_automatic_approval_activates_a_table_with_unmeasured_models(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No probe, no gate run, no active table before it: automatic approval still activates the proposal."""
    db, result = _build(tmp_path, monkeypatch, models=MODELS, rows=ROWS, gates={}, quota=QUOTA)
    assert result is not None and result["status"] == "PROPOSAL", result
    stored = rp.create_proposal(db)
    assert stored["status"] == "PROPOSAL"

    assert rp.auto_approve_blockers(db, stored) == []
    out = rp.maybe_auto_approve(db, stored)

    assert out["status"] == "APPROVED", out
    active = reg.get_active_routing_table(db_path=db)
    assert active.version == stored["version_id"]
    assert active.candidates_for(RoutingTier.STANDARD) == tuple(stored["assignments"]["STANDARD"])


def test_a_model_that_is_not_active_still_blocks_the_table(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No exam is no licence: a model that is not ACTIVE in the latest snapshot still cannot be activated."""
    db, result = _build(tmp_path, monkeypatch, models=MODELS, rows=ROWS, gates={}, quota=QUOTA)
    assert result is not None and result["status"] == "PROPOSAL", result
    stored = rp.create_proposal(db)
    assert stored["status"] == "PROPOSAL"
    _save(db, MODELS, [row if row.ref != "vibe:glm-5-3" else _reserve("vibe:glm-5-3") for row in ROWS], QUOTA)

    with pytest.raises(rp.ProposalError, match="not ACTIVE in the latest discovery snapshot"):
        rp.approve_proposal(db, stored["version_id"], decided_by="alice")
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        reg.get_active_routing_table(db_path=db)
    # The engine's own answer drops that model instead of naming it, so the table it builds stays activatable.
    fresh = rp.build_v2_proposal(db)
    assert "vibe:glm-5-3" not in _refs_of(fresh["assignments"])


# --- ADR 0024 §2-§3: advisor plan integration --------------------------------------------------------

def _store_review_plan(
    db: Path,
    *,
    review_id: str = "MR-20261222T120000Z-test0001",
    tiers: dict[str, list[dict[str, str]]],
    leave_out: list[dict[str, str]] | None = None,
    notes: str = "Advisor plan.",
) -> None:
    plan_doc = {
        "tiers": {
            tier: tiers.get(tier, [])
            for tier in ("ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC")
        },
        "leave_out": leave_out or [],
        "notes": notes,
    }
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_reviews(
                   review_id, created_at, status, reasons_json, facts_json, state_json,
                   plan_json, dropped_json, notes, turn_id, backend, model, error
               ) VALUES(?, ?, 'ACCEPTED', '[]', '{}', '{}', ?, '[]', ?, NULL, 'claude', 'claude:opus', NULL)""",
            (review_id, "2026-12-22T12:00:00.000000Z", json.dumps(plan_doc), notes),
        )
        conn.commit()


def test_advisor_plan_orders_tiers_and_unlisted_models_follow_in_fallback_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = [
        _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
        _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
        _model("agy:gemini-4-helium-high", "gemini", pool="Gemini Models"),
        _model("vibe:glm-5-3", "glm", pool="Vibe"),
    ]
    db, no_plan = _build(
        tmp_path,
        monkeypatch,
        models=models,
        rows=[_active(m.ref) for m in models],
        gates={},
        published={"gemini-4-neon-high": 70.0, "gemini-4-argon-high": 60.0, "gemini-4-helium-high": 40.0},
    )
    assert rp.V2_ENGINE_VERSION == "5.1.0-advisor-plan"
    assert "review_id" not in no_plan["evidence"]
    assert no_plan["assignments"]["CRITICAL"][0] == "agy:gemini-4-neon-high"
    # Without a plan, no candidate carries advisor_reason.
    entry_no_plan = next(r for r in no_plan["rationale"] if r["tier"] == "CRITICAL")["candidates"]
    assert all("advisor_reason" not in c for c in entry_no_plan)

    _store_review_plan(
        db,
        tiers={
            "ENTRY": [{"ref": "agy:gemini-4-helium-high", "why": "Cheapest and fast."}],
            "CRITICAL": [{"ref": "agy:gemini-4-argon-high", "why": "Best verifier in practice."}],
        },
    )
    with_plan = rp.build_v2_proposal(db)
    assert with_plan["status"] == "PROPOSAL"
    assert with_plan["evidence"]["review_id"] == "MR-20261222T120000Z-test0001"
    # Plan leads, unlisted models follow in fallback order.
    assert with_plan["assignments"]["ENTRY"][0] == "agy:gemini-4-helium-high"
    assert with_plan["assignments"]["ENTRY"][1] == "agy:gemini-4-neon-high"
    assert with_plan["assignments"]["CRITICAL"][0] == "agy:gemini-4-argon-high"
    assert with_plan["assignments"]["CRITICAL"][1] == "agy:gemini-4-neon-high"
    crit_cands = {c["ref"]: c for c in next(r for r in with_plan["rationale"] if r["tier"] == "CRITICAL")["candidates"]}
    assert crit_cands["agy:gemini-4-argon-high"]["advisor_reason"] == "Best verifier in practice."
    assert "advisor_reason" not in crit_cands["agy:gemini-4-neon-high"]


def test_advisor_plan_leave_out_and_broken_last_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = [
        _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
        _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
        _model("agy:gemini-4-helium-high", "gemini", pool="Gemini Models"),
    ]
    db, _ = _build(
        tmp_path,
        monkeypatch,
        models=models,
        rows=[_active(m.ref) for m in models],
        gates={},
        published={"gemini-4-neon-high": 70.0, "gemini-4-argon-high": 60.0, "gemini-4-helium-high": 40.0},
    )
    _dispatch(db, "agy:gemini-4-argon-high", ["FAILED", "FAILED", "FAILED"], kind="verification")
    _store_review_plan(
        db,
        tiers={"CRITICAL": [{"ref": "agy:gemini-4-argon-high", "why": "Plan put it first, but it is broken."}]},
        leave_out=[{"ref": "agy:gemini-4-helium-high", "why": "Not worth using."}],
    )
    res = rp.build_v2_proposal(db)
    crit = res["assignments"]["CRITICAL"]
    assert "agy:gemini-4-helium-high" not in crit
    assert crit[-1] == "agy:gemini-4-argon-high"
    assert crit[0] == "agy:gemini-4-neon-high"

    # When every model is in leave_out, the tier is not left empty.
    with connect(db) as conn:
        conn.execute("DELETE FROM model_reviews")
        conn.commit()
    _store_review_plan(
        db,
        tiers={},
        leave_out=[
            {"ref": "agy:gemini-4-neon-high", "why": "out"},
            {"ref": "agy:gemini-4-argon-high", "why": "out"},
            {"ref": "agy:gemini-4-helium-high", "why": "out"},
        ],
    )
    res_all_out = rp.build_v2_proposal(db)
    assert res_all_out["status"] == "PROPOSAL"
    assert len(res_all_out["assignments"]["CRITICAL"]) >= 1
    assert res_all_out["assignments"]["CRITICAL"][-1] == "agy:gemini-4-argon-high"


def test_the_plan_is_not_diluted_by_a_family_it_did_not_choose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fallback keeps one model of every family; the advisor's own choice only needs two in the top tiers."""
    gemini = ["agy:gemini-4-neon-high", "agy:gemini-4-argon-high", "agy:gemini-4-hydrogen-high",
              "agy:gemini-4-helium-high"]
    models = [_model(ref, "gemini", pool="Gemini Models") for ref in gemini] + [
        _model("vibe:deepseek-v4", "deepseek", pool="Vibe"), _model("vibe:glm-5-3", "glm", pool="Vibe")]
    db, no_plan = _build(tmp_path, monkeypatch, models=models, rows=[_active(m.ref) for m in models], gates={},
                         published={"gemini-4-neon-high": 70.0, "deepseek-v4": 31.0})
    assert {"vibe:deepseek-v4", "vibe:glm-5-3"} <= set(no_plan["assignments"]["STANDARD"])

    ranked = [{"ref": ref, "why": "chosen"} for ref in gemini]
    _store_review_plan(db, tiers={"STANDARD": ranked, "CRITICAL": ranked})
    with_plan = rp.build_v2_proposal(db)["assignments"]
    assert with_plan["STANDARD"] == gemini
    # A top tier with one family gets the best model of another one, in the last place.
    assert with_plan["CRITICAL"] == [*gemini[:3], "vibe:deepseek-v4"]


def test_pin_before_plan_and_spillover_placement_after_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import eligibility, model_pins

    models = [
        _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
        _model("agy:gemini-4-argon-high", "gemini", pool="Gemini Models"),
        _model("claude:opus", "claude", pool="Claude"),
    ]
    db, _ = _build(
        tmp_path,
        monkeypatch,
        models=models,
        rows=[_active(m.ref) for m in models],
        gates={},
        published={"gemini-4-neon-high": 70.0, "gemini-4-argon-high": 60.0},
    )
    monkeypatch.setattr(eligibility, "spillover_backends", lambda: frozenset({"claude"}))
    monkeypatch.setattr(model_pins, "load_pins", lambda: {"STANDARD": ["agy:gemini-4-argon-high"]})
    _store_review_plan(
        db,
        tiers={
            "ENTRY": [
                {"ref": "claude:opus", "why": "Advisor put spillover first."},
                {"ref": "agy:gemini-4-neon-high", "why": "Second."},
            ],
            "STANDARD": [
                {"ref": "agy:gemini-4-neon-high", "why": "Plan first."},
            ],
        },
    )
    res = rp.build_v2_proposal(db)
    assert res["assignments"]["STANDARD"][0] == "agy:gemini-4-argon-high"  # pin wins over plan
    assert res["assignments"]["ENTRY"][0] == "agy:gemini-4-neon-high"
    assert res["assignments"]["ENTRY"][1] == "claude:opus"  # spillover stays second


def test_proposal_with_plan_passes_v2_blockers_and_auto_approves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = [
        _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
        _model("vibe:glm-5-3", "glm", pool="Vibe"),
    ]
    db, _ = _build(
        tmp_path,
        monkeypatch,
        models=models,
        rows=[_active(m.ref) for m in models],
        gates={},
        published={"gemini-4-neon-high": 70.0},
    )
    _store_review_plan(
        db,
        tiers={
            "ENTRY": [{"ref": "vibe:glm-5-3", "why": "Fast."}],
            "CRITICAL": [{"ref": "vibe:glm-5-3", "why": "Top choice."}],
        },
    )
    stored = rp.create_proposal(db)
    assert stored["status"] == "PROPOSAL"
    assert rp.auto_approve_blockers(db, stored) == []
    approved = rp.maybe_auto_approve(db, stored)
    assert approved is not None and approved["status"] == "APPROVED"
    active = reg.get_active_routing_table(db_path=db)
    assert active.candidates_for(RoutingTier.ENTRY)[0] == "vibe:glm-5-3"
