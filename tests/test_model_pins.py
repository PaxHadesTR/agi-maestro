"""ADR 0011 §11: the owner's pins in ``config.toml``, the proposals that keep them, and the two GUI operations.

Every backend here is a fake, every database a temp file and every configuration a throw-away file
(``AGI_MAESTRO_CONFIG``), so no test reads or writes the developer's installation. Nothing starts an Engine, a
backend CLI or a network call.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli
from agi_maestro import discovery
from agi_maestro import model_ops
from agi_maestro import model_pins as pins_module
from agi_maestro import model_probes as mp
from agi_maestro import model_registry as reg
from agi_maestro import model_routing_proposals as rp
from agi_maestro import paths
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

BASE = {"ENTRY": "agy:gemini-4-hydrogen-medium", "STANDARD": "agy:gemini-4-hydrogen-high",
        "CRITICAL": "agy:gemini-4-argon-medium", "CATASTROPHIC": "agy:gemini-4-argon-high"}


# --- helpers -----------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str = "") -> Path:
    """A throw-away config.toml the program reads: the real one is never touched."""
    path = tmp_path / "config" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(path))
    return path


def _model(ref: str, family: str, *, pool: str | None = None) -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug),
                     effort=reg.model_effort(slug), quota_pool=pool)


def _active(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.ACTIVE, reason=None, detail="")


def _excluded(ref: str, reason: EligibilityReason, detail: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=reason, detail=detail)


def _save(db: Path, models: list[ModelInfo], rows: list[EligibilityRow],
          quota: list[tuple[str, QuotaReading]] | None = None) -> None:
    backends = sorted({model.backend for model in models})
    snapshot = discovery.Snapshot(
        taken_at="2026-12-21T09:00:00.000000Z",
        host=discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=1, gpus=[], data_dir="C:/x"),
        discoveries=[Discovery(backend=backend, installed=True, logged_in=True) for backend in backends],
        models=list(models), quota=list(quota or ()), eligibility=list(rows),
    )
    discovery.save_snapshot(db, snapshot)


def _gate(find: float | None, verify: float | None, tokens: int | None) -> dict[str, Any]:
    return {"complete": True, "find_accuracy": find, "verify_accuracy": verify,
            "tokens_per_call": tokens, "latency_per_call": 10.0, "latency_median": 10.0}


def _gates(monkeypatch: pytest.MonkeyPatch, gates: dict[str, dict[str, Any]]) -> None:
    monkeypatch.setattr(rp, "_measurements", lambda _db: gates)


def _no_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the snapshot the test saved: ``propose_document`` recomputes the eligibility from its own gate rows.

    That recomputation reads the gate runs the database holds, and these tests inject the gate facts through
    ``rp._measurements`` (the seam the engine reads) instead of running a model, so the refresh would replace the
    snapshot's ACTIVE rows with rows measured from nothing. The pin's own behaviour is what is under test here.
    """
    monkeypatch.setattr("agi_maestro.discovery.refresh_eligibility", lambda *args, **kwargs: None)


def _probe(db: Path, ref: str) -> None:
    backend, _, slug = ref.partition(":")
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _probe_all(db: Path) -> None:
    """A PASSED probe for every model of the scenario: what a manual candidate needs before it may be activated."""
    for model in MODELS:
        _probe(db, model.ref)


MODELS = [
    _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-hydrogen-high", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-hydrogen-medium", "gemini", pool="Gemini Models"),
    _model("agy:gemini-4-argon-high", "gemini", pool="Gemini 4 Argon"),
    _model("vibe:glm-5-3", "glm", pool="Vibe"),
    _model("claude:opus", "claude", pool="Claude"),
]
ROWS = [_active(model.ref) for model in MODELS]
GATES = {
    "gemini-4-neon-high": _gate(0.97, 0.96, 28000),
    "gemini-4-hydrogen-high": _gate(0.97, 0.90, 22000),
    "gemini-4-hydrogen-medium": _gate(0.90, 0.80, 9000),
    "gemini-4-argon-high": _gate(0.96, 0.958, 31000),
    "vibe:glm-5-3": _gate(0.90, 0.92, 12000),
    "claude:opus": _gate(0.98, 0.97, 30000),
}
QUOTA = [
    ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, source="agy /usage")),
    ("agy", QuotaReading(pool="Gemini 4 Argon", percent_left=60.0, source="agy /usage")),
    ("vibe", QuotaReading(pool="Vibe", percent_left=90.0, source="vibe")),
    ("claude", QuotaReading(pool="Claude", percent_left=70.0, source="claude")),
]


@pytest.fixture()
def scenario(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, pytest.MonkeyPatch]:
    """A database with a discovery snapshot of six models, no configuration file yet."""
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch)
    return db, monkeypatch


# --- the table of config.toml -------------------------------------------------------------------------

def test_the_pins_table_is_read_in_the_order_it_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["agy:gemini-4-neon-high", "claude:opus"]
ENTRY = ["gemini-4-hydrogen-medium"]
""")
    pins = pins_module.load_pins()
    assert pins == {"ENTRY": ("agy:gemini-4-hydrogen-medium",),
                    "CRITICAL": ("agy:gemini-4-neon-high", "claude:opus")}
    # The tier order is the table's own, never the file's: a view never changes shape with the file's key order.
    assert list(pin for pin in pins) == ["ENTRY", "CRITICAL"]


def test_an_unknown_pin_tier_is_a_configuration_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, """[routing.pins]
URGENT = ["agy:gemini-4-neon-high"]
""")
    with pytest.raises(pins_module.PinError, match="unknown tier 'URGENT'.*ENTRY, STANDARD, CRITICAL, CATASTROPHIC"):
        pins_module.load_pins()


@pytest.mark.parametrize("value", ['"agy:gemini-4-neon-high"', "3", "true"])
def test_a_pin_that_is_not_a_list_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             value: str) -> None:
    _config(tmp_path, monkeypatch, f"""[routing.pins]
CRITICAL = {value}
""")
    with pytest.raises(pins_module.PinError, match="must be an ordered list of model refs"):
        pins_module.load_pins()


@pytest.mark.parametrize("ref", ['"not a ref!"', '"agy:"', '"agy:UPPER CASE"', "5"])
def test_a_malformed_pin_ref_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ref: str) -> None:
    _config(tmp_path, monkeypatch, f"""[routing.pins]
CRITICAL = [{ref}]
""")
    with pytest.raises(pins_module.PinError):
        pins_module.load_pins()


def test_a_repeated_pin_in_one_tier_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["agy:gemini-4-neon-high", "agy:gemini-4-neon-high"]
""")
    with pytest.raises(pins_module.PinError, match="names agy:gemini-4-neon-high twice"):
        pins_module.load_pins()


def test_the_same_tier_twice_in_another_case_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["agy:gemini-4-neon-high"]
critical = ["claude:opus"]
""")
    with pytest.raises(pins_module.PinError, match="names the tier CRITICAL twice"):
        pins_module.load_pins()


def test_a_file_without_the_table_has_no_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, "[engine]\nmax_jobs = 2\n")
    assert pins_module.load_pins() == {}
    assert pins_module.load_pins({}) == {}


# --- writing it ---------------------------------------------------------------------------------------

def test_writing_the_pins_keeps_every_other_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _config(tmp_path, monkeypatch, """# the engine
[engine]
max_jobs = 2

[policy]
# keep the verdicts independent
min_relative_capacity = 0.2
""")
    target = pins_module.write_pins({"CRITICAL": ["claude:opus", "agy:gemini-4-neon-high"]})
    assert target == path
    text = path.read_text(encoding="utf-8")
    assert "# the engine" in text and "min_relative_capacity = 0.2" in text
    assert "# keep the verdicts independent" in text
    assert "[routing.pins]" in text
    assert 'CRITICAL = ["claude:opus", "agy:gemini-4-neon-high"]' in text
    # Written in the order given, which is the owner's order.
    assert pins_module.load_pins() == {"CRITICAL": ("claude:opus", "agy:gemini-4-neon-high")}


def test_writing_an_empty_table_removes_it_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _config(tmp_path, monkeypatch, """[routing.pins]
ENTRY = ["agy:gemini-4-hydrogen-medium"]

[engine]
max_jobs = 2
""")
    pins_module.write_pins({})
    text = path.read_text(encoding="utf-8")
    assert "[routing.pins]" not in text
    assert "[engine]" in text and "max_jobs = 2" in text
    assert pins_module.load_pins() == {}


def test_set_pin_appends_moves_and_keeps_the_pin_it_already_had(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, "")
    out = pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high")
    assert out["status"] == "PINNED" and out["position"] == 1
    out = pins_module.set_pin("CRITICAL", "claude:opus")
    assert out["position"] == 2
    # Pinning a model that is already pinned, without a position, keeps its place.
    out = pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high")
    assert out["position"] == 1
    assert pins_module.load_pins()["CRITICAL"] == ("agy:gemini-4-neon-high", "claude:opus")
    # A position moves it, and clamps into the list.
    out = pins_module.set_pin("CRITICAL", "claude:opus", position=1)
    assert pins_module.load_pins()["CRITICAL"] == ("claude:opus", "agy:gemini-4-neon-high")
    out = pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high", position=99)
    assert pins_module.load_pins()["CRITICAL"] == ("claude:opus", "agy:gemini-4-neon-high")


def test_unpin_removes_one_pin_then_the_tier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _config(tmp_path, monkeypatch, "")
    pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high")
    pins_module.set_pin("CRITICAL", "claude:opus")
    pins_module.set_pin("ENTRY", "agy:gemini-4-hydrogen-medium")
    out = pins_module.unpin("CRITICAL", "claude:opus")
    assert out["status"] == "UNPINNED" and out["removed"] == ["claude:opus"]
    assert pins_module.load_pins()["CRITICAL"] == ("agy:gemini-4-neon-high",)
    out = pins_module.unpin("CRITICAL")
    assert out["removed"] == ["agy:gemini-4-neon-high"]
    assert "CRITICAL" not in pins_module.load_pins()
    assert pins_module.load_pins()["ENTRY"] == ("agy:gemini-4-hydrogen-medium",)
    # Unpinning what is not pinned changes nothing and writes nothing.
    before = paths.config_path().read_bytes()
    assert pins_module.unpin("CRITICAL", "claude:opus")["status"] == "NOT_PINNED"
    assert paths.config_path().read_bytes() == before


def test_a_pin_write_the_program_would_refuse_never_replaces_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _config(tmp_path, monkeypatch, "[engine]\nmax_jobs = 2\n")
    before = path.read_bytes()
    with pytest.raises(pins_module.PinError):
        pins_module.write_pins({"NOPE": ["agy:gemini-4-neon-high"]})
    assert path.read_bytes() == before


def test_a_comment_between_the_tables_survives_a_pin_write(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    path = _config(tmp_path, monkeypatch, """[engine]
max_jobs = 2

# the routing table's pins
[routing.pins]
ENTRY = ["agy:gemini-4-hydrogen-medium"]

[repair]
max_attempts = 3
""")
    pins_module.set_pin("CRITICAL", "claude:opus")
    text = path.read_text(encoding="utf-8")
    assert "# the routing table's pins" in text
    assert "[repair]" in text and "max_attempts = 3" in text
    assert pins_module.load_pins()["ENTRY"] == ("agy:gemini-4-hydrogen-medium",)


def test_parse_assignment_names_the_shape_it_takes() -> None:
    assert pins_module.parse_assignment(" CRITICAL=agy:x-high ") == ("CRITICAL", "agy:x-high")
    with pytest.raises(pins_module.PinError, match="expected TIER=REF"):
        pins_module.parse_assignment("CRITICAL")
    with pytest.raises(pins_module.PinError, match="unknown tier"):
        pins_module.parse_assignment("URGENT=agy:x")


# --- the proposal: pins first, the ranking fills the rest -----------------------------------------------

def test_a_pin_goes_first_and_the_ranking_fills_the_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, """[routing.pins]
ENTRY = ["vibe:glm-5-3"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    entry = result["assignments"]["ENTRY"]
    assert entry[0] == "vibe:glm-5-3"  # pinned first, although the ranking prefers the gemini models
    assert len(entry) <= rp.MAX_CANDIDATES_PER_TIER
    assert len(entry) > 1  # the ranking still fills the places the pins left open
    assert result["evidence"]["pins"] == {"ENTRY": ["vibe:glm-5-3"]}
    tier = next(one for one in result["rationale"] if one["tier"] == "ENTRY")
    assert tier["pinned"] == ["vibe:glm-5-3"]
    assert tier["candidates"][0]["pinned"] is True
    assert "Pinned first, in this order: vibe:glm-5-3." in tier["reason"]


def _advisor_plan(db: Path, tiers: dict[str, list[str]]) -> None:
    """An ACCEPTED review whose plan orders the tiers: the table builder reads it through ``current_plan``."""
    plan = {
        "tiers": {name: [{"ref": ref, "why": "the advisor's order"} for ref in refs]
                  for name, refs in tiers.items()},
        "leave_out": [],
        "notes": "",
    }
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_reviews(review_id, created_at, status, reasons_json, facts_json, state_json,
                   plan_json, dropped_json, notes, turn_id, backend, model, error)
               VALUES('REV-1', '2026-12-21T10:00:00+00:00', 'ACCEPTED', '[]', '{}', '{}', ?, '[]', '', NULL,
                      'claude', 'claude:opus', NULL)""",
            (json.dumps(plan),),
        )
        conn.commit()


def test_a_pinned_family_does_not_stand_for_the_second_verifier_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-a-3: the advisor's order puts four gemini models before claude, and one gemini pin is no second family.

    The pins count toward the two families the critical tiers need, so a tier whose pins are all gemini still takes a
    candidate of another family from the ranking: counting only the cap's own picks left CRITICAL one family and the
    whole proposal UNRESOLVED.
    """
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _advisor_plan(db, {"CRITICAL": ["agy:gemini-4-neon-high", "agy:gemini-4-hydrogen-high",
                                   "agy:gemini-4-hydrogen-medium", "agy:gemini-4-argon-high", "claude:opus"]})
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["agy:gemini-4-neon-high"]
""")
    result = rp.build_v2_proposal(db)

    assert result is not None
    assert result["status"] == "PROPOSAL", result.get("detail")
    critical = result["assignments"]["CRITICAL"]
    assert critical[0] == "agy:gemini-4-neon-high"  # the pin stays first
    assert "claude:opus" in critical  # the second family, although the plan named four gemini models first
    assert any(ref.startswith("agy:") for ref in critical)
    assert len(critical) <= rp.MAX_CANDIDATES_PER_TIER


def test_pins_are_never_evicted_even_past_the_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    # Five pins in a tier whose cap is four, in an order the ranking would never produce.
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["vibe:glm-5-3", "agy:gemini-4-hydrogen-high", "agy:gemini-4-hydrogen-medium",
            "agy:gemini-4-neon-high", "claude:opus"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    critical = result["assignments"]["CRITICAL"]
    assert critical[:5] == ["vibe:glm-5-3", "agy:gemini-4-hydrogen-high", "agy:gemini-4-hydrogen-medium",
                            "agy:gemini-4-neon-high", "claude:opus"]
    assert len(critical) == 5  # nothing was evicted, and nothing could be added


def test_an_unavailable_pin_is_skipped_named_and_alerted(tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    models = MODELS + [_model("codex:gpt-5-2", "gpt", pool="Codex")]
    rows = ROWS + [_excluded("codex:gpt-5-2", EligibilityReason.QUOTA_TOO_SMALL,
                             "about 8 calls per weekly window, 20% of agy's largest pool (40) is 8")]
    _save(db, models, rows, QUOTA)
    _gates(monkeypatch, {**GATES, "codex:gpt-5-2": _gate(0.99, 0.99, 5000)})
    _config(tmp_path, monkeypatch, """[routing.pins]
CRITICAL = ["codex:gpt-5-2", "agy:gemini-4-neon-high"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    critical = result["assignments"]["CRITICAL"]
    assert "codex:gpt-5-2" not in critical  # skipped: its pool cannot take a worker's second pass
    assert critical[0] == "agy:gemini-4-neon-high"  # the next pin is still first
    tier = next(one for one in result["rationale"] if one["tier"] == "CRITICAL")
    assert tier["pinned"] == ["codex:gpt-5-2", "agy:gemini-4-neon-high"]  # the pin stays in the table
    assert tier["pins_unavailable"] == [{
        "tier": "CRITICAL", "ref": "codex:gpt-5-2", "reason": "QUOTA_TOO_SMALL",
        "detail": "about 8 calls per weekly window, 20% of agy's largest pool (40) is 8",
    }]
    assert "Pin(s) skipped for now, and kept: codex:gpt-5-2 (QUOTA_TOO_SMALL" in tier["reason"]
    assert result["evidence"]["pins"]["CRITICAL"] == ["codex:gpt-5-2", "agy:gemini-4-neon-high"]
    assert result["evidence"]["pins_unavailable"][0]["reason"] == "QUOTA_TOO_SMALL"
    # The alert reads the same evaluation: one entry per pin that cannot be used now.
    assert rp.pinned_unavailable(db) == [{
        "tier": "CRITICAL", "ref": "codex:gpt-5-2", "reason": "QUOTA_TOO_SMALL",
        "detail": "about 8 calls per weekly window, 20% of agy's largest pool (40) is 8",
    }]


@pytest.mark.parametrize("reason", [EligibilityReason.HARD_POLICY, EligibilityReason.USER_POLICY,
                                    EligibilityReason.NOT_LOGGED_IN])
def test_a_pin_the_policy_or_the_login_refuses_is_skipped_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: EligibilityReason
) -> None:
    db = _db(tmp_path)
    rows = [row if row.ref != "claude:opus" else _excluded("claude:opus", reason, "as the snapshot recorded")
            for row in ROWS]
    _save(db, MODELS, rows, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, """[routing.pins]
ENTRY = ["claude:opus"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    assert "claude:opus" not in result["assignments"]["ENTRY"]
    unavailable = rp.pinned_unavailable(db)
    assert [(one["ref"], one["reason"]) for one in unavailable] == [("claude:opus", reason.value)]


def test_a_pin_without_a_gate_run_is_used_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No gate run is no reason to skip a pin (ADR 0024 §4): the owner's order is what the tier follows."""
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, {**GATES, "claude:opus": {**GATES["claude:opus"], "complete": False}})
    _config(tmp_path, monkeypatch, """[routing.pins]
CATASTROPHIC = ["claude:opus"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    assert result["assignments"]["CATASTROPHIC"][0] == "claude:opus"
    tier = next(one for one in result["rationale"] if one["tier"] == "CATASTROPHIC")
    assert tier["pinned"] == ["claude:opus"]
    assert tier["pins_unavailable"] == []
    assert rp.pinned_unavailable(db) == []


def test_a_pin_the_snapshot_does_not_list_is_skipped_and_kept(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, """[routing.pins]
STANDARD = ["agy:gemini-5-unknown-high"]
""")
    result = rp.build_v2_proposal(db)
    assert result is not None
    assert rp.pinned_unavailable(db) == [{
        "tier": "STANDARD", "ref": "agy:gemini-5-unknown-high", "reason": "NOT_IN_SNAPSHOT",
        "detail": "it is not in the latest discovery snapshot",
    }]
    assert pins_module.load_pins()["STANDARD"] == ("agy:gemini-5-unknown-high",)


def test_a_pins_table_that_does_not_read_is_an_unresolved_proposal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, """[routing.pins]
URGENT = ["agy:gemini-4-neon-high"]
""")
    result = rp.build_v2_proposal(db)
    assert result["status"] == "UNRESOLVED"
    assert "the routing pins cannot be read" in result["detail"]
    # and the alert names the configuration error instead of losing the pins silently
    assert rp.pinned_unavailable(db)[0]["reason"] == "CONFIG_ERROR"


def test_a_pinned_claude_model_is_used_first_in_entry(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0023 §1: the spillover is a placement the pins override, not a rule that hides a pinned model."""
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    # Without a pin the claude model is the entry tier's quota spillover: second, used only when the ones above it
    # ran out of quota.
    _config(tmp_path, monkeypatch, "")
    unpinned = rp.build_v2_proposal(db)
    assert unpinned["assignments"]["ENTRY"][1] == "claude:opus"
    assert unpinned["evidence"]["spillover"]["ENTRY"] == "claude:opus"
    # Pinned first: it is the tier's first choice, and it is no longer the tier's spillover — there is none left.
    _config(tmp_path, monkeypatch, """[routing.pins]
ENTRY = ["claude:opus"]
""")
    pinned = rp.build_v2_proposal(db)
    assert pinned["assignments"]["ENTRY"][0] == "claude:opus"
    entry = next(one for one in pinned["rationale"] if one["tier"] == "ENTRY")
    assert entry["candidates"][0]["pinned"] is True
    assert entry["candidates"][0]["spillover"] is False
    assert "ENTRY" not in pinned["evidence"]["spillover"]
    # CRITICAL ranks it like every other candidate, pinned or not (ADR 0023 §1).
    assert "claude:opus" in pinned["assignments"]["CRITICAL"]


def test_a_pin_change_creates_and_auto_activates_a_proposal(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, "")
    _no_refresh(monkeypatch)
    # The table the installation starts from: the ranking's own answer, with no pins. No probe is needed for the
    # automatic approval any more (ADR 0024 §4), so the first proposal is the first active table.
    first = model_ops.propose_document(db)
    assert first["status"] == "PROPOSAL"
    assert first["auto_approval"]["status"] == "APPROVED"
    assert reg.get_active_routing_table(db_path=db).candidates_for(reg.RoutingTier.ENTRY)[0] != "vibe:glm-5-3"

    # The owner pins GLM first in ENTRY: a proposal follows at once, and automatic approval activates it.
    pins_module.set_pin("ENTRY", "vibe:glm-5-3")
    after = model_ops.propose_document(db)
    assert after["status"] == "PROPOSAL"
    assert after["auto_approval"]["status"] == "APPROVED"
    active = reg.get_active_routing_table(db_path=db)
    assert active.candidates_for(reg.RoutingTier.ENTRY)[0] == "vibe:glm-5-3"
    # A second run with the same pins changes nothing, so the table the pins describe is the active one.
    assert model_ops.propose_document(db)["status"] == "NO_CHANGE"


# --- the terminal ------------------------------------------------------------------------------------

def test_the_pins_command_shows_every_pin_and_its_state(scenario: tuple[Path, pytest.MonkeyPatch]) -> None:
    db, _monkey = scenario
    pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high")
    pins_module.set_pin("CRITICAL", "codex:gpt-5-2")
    document = rp.pinned_document(db)
    assert document["pins"] == {"CRITICAL": ["agy:gemini-4-neon-high", "codex:gpt-5-2"]}
    rows = {(row["tier"], row["ref"]): row for row in document["tiers"]}
    available = rows[("CRITICAL", "agy:gemini-4-neon-high")]
    assert available["available"] is True and available["reason"] is None
    assert available["family"] == "gemini"
    assert available["gate_accuracy"] == GATES["gemini-4-neon-high"]["verify_accuracy"]
    unavailable = rows[("CRITICAL", "codex:gpt-5-2")]
    assert unavailable["available"] is False and unavailable["reason"] == "NOT_IN_SNAPSHOT"
    assert [one["ref"] for one in document["unavailable"]] == ["codex:gpt-5-2"]
    assert document["path"].endswith("config.toml")


def test_the_pins_command_prints_a_table_without_json(scenario: tuple[Path, pytest.MonkeyPatch],
                                                      monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    """`models pins` is one of the commands whose document a person could not read: it prints words instead."""
    db, _monkey = scenario
    pins_module.set_pin("CRITICAL", "agy:gemini-4-neon-high")
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "pins"])

    cli.main()

    text = capsys.readouterr().out
    assert "Pins in" in text and "config.toml" in text
    assert "CRITICAL" in text and "agy:gemini-4-neon-high" in text
    assert "usable now" in text
    assert not text.lstrip().startswith("{")


def test_the_pin_command_writes_the_table_and_proposes(scenario: tuple[Path, pytest.MonkeyPatch],
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    db, _monkey = scenario
    _no_refresh(monkeypatch)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr(cli, "_require_interactive_confirmation",
                        lambda verb, target: "tester")
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "pin", "ENTRY=vibe:glm-5-3", "--json"])
    cli.main()
    assert pins_module.load_pins() == {"ENTRY": ("vibe:glm-5-3",)}
    # The proposal follows the pin at once, and automatic approval activates it (no probe is asked for, ADR 0024 §4).
    assert rp.pending_proposal(db) is None
    assert reg.get_active_routing_table(db_path=db).candidates_for(reg.RoutingTier.ENTRY)[0] == "vibe:glm-5-3"


def test_the_unpin_command_removes_the_pin_and_proposes(scenario: tuple[Path, pytest.MonkeyPatch],
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    db, _monkey = scenario
    _no_refresh(monkeypatch)
    pins_module.set_pin("ENTRY", "vibe:glm-5-3")
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr(cli, "_require_interactive_confirmation", lambda verb, target: "tester")
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "unpin", "ENTRY", "--json"])
    cli.main()
    assert pins_module.load_pins() == {}
    # The proposal that follows is activated like any other (ADR 0024 §4), and its ENTRY no longer starts with GLM.
    assert rp.pending_proposal(db) is None
    assert reg.get_active_routing_table(db_path=db).candidates_for(reg.RoutingTier.ENTRY)[0] != "vibe:glm-5-3"


def test_the_pin_command_refuses_a_non_interactive_terminal(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(db.parent.parent),
                                   "AGI_MAESTRO_DB": str(db),
                                   "AGI_MAESTRO_CONFIG": str(tmp_path / "config" / "config.toml")})
    proc = subprocess.run(
        [sys.executable, "-m", "agi_maestro", "models", "pin", "ENTRY=vibe:glm-5-3"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 3 and "interactive terminal" in proc.stdout + proc.stderr
    assert not (tmp_path / "config" / "config.toml").exists()  # nothing was written


def test_the_unpin_command_refuses_a_non_interactive_terminal(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(db.parent.parent),
                                   "AGI_MAESTRO_DB": str(db),
                                   "AGI_MAESTRO_CONFIG": str(tmp_path / "config" / "config.toml")})
    proc = subprocess.run(
        [sys.executable, "-m", "agi_maestro", "models", "unpin", "ENTRY"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 3 and "interactive terminal" in proc.stdout + proc.stderr


def test_the_pin_commands_are_in_the_parser_with_json() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["models", "pin", "ENTRY=agy:x-high", "--position", "2", "--json"])
    assert (args.models_command, args.assignment, args.position, args.json) == ("pin", "ENTRY=agy:x-high", 2, True)
    args = parser.parse_args(["models", "unpin", "ENTRY=agy:x-high", "--json"])
    assert (args.models_command, args.assignment) == ("unpin", "ENTRY=agy:x-high")
    args = parser.parse_args(["models", "pins", "--json"])
    assert args.models_command == "pins" and args.json is True


# --- the GUI operations -------------------------------------------------------------------------------

def _gui(db: Path):
    from agi_maestro import gui_decisions

    return gui_decisions


def test_the_pins_operation_previews_the_diff_and_writes_the_table(
    scenario: tuple[Path, pytest.MonkeyPatch]
) -> None:
    db, monkey = scenario
    _no_refresh(monkey)
    gui = _gui(db)
    pins_module.set_pin("ENTRY", "agy:gemini-4-hydrogen-medium")
    document = gui.preview(db, gui.FAMILY_ROUTING_PINS_SET,
                           {"pins": {"ENTRY": [], "STANDARD": ["agy:gemini-4-hydrogen-high"]}})
    assert document["class"] == "critical" and document["critical"] is True
    items = {item["id"]: item for item in document["items"]}
    assert items["ENTRY"]["before"] == "agy:gemini-4-hydrogen-medium"
    assert items["ENTRY"]["after"] == "(none)"
    assert items["STANDARD"]["after"] == "agy:gemini-4-hydrogen-high"
    assert any("A new routing-table proposal is built at once" in warning for warning in document["warnings"])

    out = gui.commit(db, gui.FAMILY_ROUTING_PINS_SET,
                     {"pins": {"ENTRY": [], "STANDARD": ["agy:gemini-4-hydrogen-high"]}}, actor="tester")
    assert out["status"] == "PINS_SET"
    assert out["pins"] == {"STANDARD": ["agy:gemini-4-hydrogen-high"]}
    assert pins_module.load_pins() == {"STANDARD": ("agy:gemini-4-hydrogen-high",)}
    assert out["proposal"]["status"] == "PROPOSAL"


def test_the_pins_operation_refuses_an_unknown_tier(scenario: tuple[Path, pytest.MonkeyPatch]) -> None:
    db, _monkey = scenario
    gui = _gui(db)
    with pytest.raises(gui.DecisionError, match="unknown tier"):
        gui.validate(gui.FAMILY_ROUTING_PINS_SET, {"pins": {"URGENT": ["agy:gemini-4-neon-high"]}}, db)
    with pytest.raises(gui.DecisionError, match="pins is required"):
        gui.validate(gui.FAMILY_ROUTING_PINS_SET, {}, db)
    with pytest.raises(gui.DecisionError, match="does not take"):
        gui.validate(gui.FAMILY_ROUTING_PINS_SET, {"pins": {}, "extra": 1}, db)


def test_the_apply_once_operation_stores_and_activates_one_table(
    scenario: tuple[Path, pytest.MonkeyPatch]
) -> None:
    db, _monkey = scenario
    gui = _gui(db)
    # The table the installation starts from, so the manual change has something to change.
    first = rp.create_proposal(db)
    _probe_all(db)
    rp.approve_proposal(db, first["version_id"], decided_by="tester")

    payload = {"tiers": {"ENTRY": ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"]}}
    document = gui.preview(db, gui.FAMILY_ROUTING_TABLE_APPLY, payload)
    assert document["class"] == "critical"
    assert [item["id"] for item in document["items"]] == ["ENTRY"]
    assert document["items"][0]["after"] == "vibe:glm-5-3, agy:gemini-4-hydrogen-medium"
    assert any("the next automatic proposal may replace it" in warning for warning in document["warnings"])

    out = gui.commit(db, gui.FAMILY_ROUTING_TABLE_APPLY, payload, actor="tester")
    assert out["status"] == "ACTIVE" and out["approved"] is True
    active = reg.get_active_routing_table(db_path=db)
    assert active.candidates_for(reg.RoutingTier.ENTRY) == ("vibe:glm-5-3", "agy:gemini-4-hydrogen-medium")
    # The table it replaced is history, not a second active row.
    assert active.version == out["version_id"]


def test_the_apply_once_operation_refuses_a_model_the_engine_cannot_use(
    scenario: tuple[Path, pytest.MonkeyPatch]
) -> None:
    db, _monkey = scenario
    gui = _gui(db)
    with pytest.raises(gui.DecisionError, match="tiers must be a non-empty object"):
        gui.validate(gui.FAMILY_ROUTING_TABLE_APPLY, {"tiers": {}}, db)
    first = rp.create_proposal(db)
    _probe_all(db)
    rp.approve_proposal(db, first["version_id"], decided_by="tester")
    with pytest.raises(gui.DecisionError, match="is not eligible"):
        gui.preview(db, gui.FAMILY_ROUTING_TABLE_APPLY, {"tiers": {"ENTRY": ["agy:gemini-9-nope-high"]}})
    # A tier the manual list names but the engine cannot verify is refused at the preview, never at the commit.
    with pytest.raises(gui.DecisionError, match="names no model"):
        gui.preview(db, gui.FAMILY_ROUTING_TABLE_APPLY, {"tiers": {"ENTRY": []}})


# --- the manual proposal takes an ordered list ----------------------------------------------------------

def test_a_manual_proposal_takes_an_ordered_candidate_list(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, "")
    first = rp.create_proposal(db)
    _probe_all(db)
    rp.approve_proposal(db, first["version_id"], decided_by="tester")

    preview = rp.manual_proposal_preview(
        db, {"ENTRY": ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"]}, note="bench: glm is enough"
    )
    assert preview["changes"] == [{
        "tier": "ENTRY",
        "from": list(reg.get_active_routing_table(db_path=db).candidates_for(reg.RoutingTier.ENTRY)),
        "to": ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"],
    }]
    out = rp.create_manual_proposal(
        db, {"ENTRY": ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"]}, note="bench: glm is enough"
    )
    assert out["assignments"]["ENTRY"] == ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"]
    assert rp.approve_proposal(db, out["version_id"], decided_by="tester")["status"] == "ACTIVE"
    assert reg.get_active_routing_table(db_path=db).candidates_for(reg.RoutingTier.ENTRY) == (
        "vibe:glm-5-3", "agy:gemini-4-hydrogen-medium")


def test_the_proposal_create_command_builds_the_list_in_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _save(db, MODELS, ROWS, QUOTA)
    _gates(monkeypatch, GATES)
    _config(tmp_path, monkeypatch, "")
    first = rp.create_proposal(db)
    _probe_all(db)
    rp.approve_proposal(db, first["version_id"], decided_by="tester")
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "models", "proposal", "create", "--json",
        "--set", "ENTRY=vibe:glm-5-3",
        "--set", "ENTRY=agy:gemini-4-hydrogen-medium",
        "--note", "bench: glm is enough",
    ])
    cli.main()
    pending = rp.pending_proposal(db)
    assert pending["assignments"]["ENTRY"] == ["vibe:glm-5-3", "agy:gemini-4-hydrogen-medium"]
