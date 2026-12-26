"""Dynamic model registry (Phase 0): hard policy, routing table, tiered routing, dynamic attestation.

Security-relevant invariants covered here:
* The hard policy is keyed by backend only (ADR 0011 §4): the calling client never changes the answer,
  and no model is denied by its name (Flash, orchestrator and agy's Claude models are measured instead).
* An unknown family and an unknown backend fail closed.
* A routing table that violates hard policy is rejected; a tier whose model is disallowed
  blocks the dispatch instead of silently falling back.
* Attestation resolves the effort-qualified model from agy's display name and refuses
  records whose internal id belongs to a different model line.
* Two efforts of one model line never count as independent verifiers.
"""

from __future__ import annotations

import sqlite3
import sys
import uuid
from pathlib import Path
from types import MappingProxyType

import pytest


from agi_maestro import model_policy  # noqa: E402
from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro.agy_adapter import AntigravityCliAdapter  # noqa: E402
from agi_maestro.model_attestation import (  # noqa: E402
    AttestationStatus,
    CrossModelStatus,
    attest_conversation_model,
    parse_gen_metadata_blob,
    verify_cross_model_independence,
)
from agi_maestro.model_policy import ModelRoutingRequest, RoutingStatus, route_model  # noqa: E402
from agi_maestro.model_registry import RoutingTable, RoutingTableError, RoutingTier  # noqa: E402
from agi_maestro.verification import verify_cross_model_independence as verification_independence  # noqa: E402
from dispatch_fakes import add_routing_table  # noqa: E402

# The table every test here routes with: an explicit, approved v2 table. Nothing is built in any more (ADR 0011 §8).
BASE_TABLE: dict[RoutingTier, str] = {
    RoutingTier.ENTRY: "agy:gemini-4-hydrogen-medium",
    RoutingTier.STANDARD: "agy:gemini-4-hydrogen-high",
    RoutingTier.CRITICAL: "agy:gemini-4-argon-medium",
    RoutingTier.CATASTROPHIC: "agy:gemini-4-argon-high",
}
APPROVED_TABLE = {tier.value: [ref] for tier, ref in BASE_TABLE.items()}


# --- helpers ---------------------------------------------------------------------------------

def _varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        out.append(b | 0x80 if val else b)
        if not val:
            return bytes(out)


def _field(num: int, payload: bytes) -> bytes:
    return _varint((num << 3) | 2) + _varint(len(payload)) + payload


def _blob(conversation_id: str, backend_model_id: str, display: str) -> bytes:
    kv = _field(20, _field(1, b"cascade_id") + _field(2, conversation_id.encode()))
    sub = _field(19, backend_model_id.encode()) + kv + _field(21, display.encode())
    return _field(1, sub)


def _conversation(tmp_path: Path, backend_model_id: str, display: str) -> tuple[str, Path]:
    conv_id = str(uuid.uuid4())
    db = tmp_path / f"{conv_id}.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
    blob = _blob(conv_id, backend_model_id, display)
    conn.execute("INSERT INTO gen_metadata VALUES (0, ?, ?)", (blob, len(blob)))
    conn.commit()
    conn.close()
    return conv_id, tmp_path


def _table(**overrides: str) -> RoutingTable:
    base = dict(BASE_TABLE)
    for tier_name, model in overrides.items():
        base[RoutingTier[tier_name]] = model
    return RoutingTable(host=reg.current_host_app(), version="test", source="TEST",
                        assignments=MappingProxyType(base))


# --- hard policy ---------------------------------------------------------------------------------

@pytest.mark.parametrize("model", [
    "gemini-3.8-flash-high", "gemini-3.8-flash-medium", "gemini-3.8-flash-low",
    "agy:gemini-3.8-flash-high", "gemini-pro-orchestrator-g1-pro",
    "claude-opus-5-5-high", "claude-sonnet-5-5-medium", "gpt-oss-120b-medium",
])
def test_agy_hard_policy_allows_every_known_family(model: str) -> None:
    """Owner decision 2026-11-27: no model is denied by name; Flash and agy's Claude models are measured."""
    assert reg.hard_policy_violation(model, reg.HOST_ANTIGRAVITY) is None
    # Allowed by the hard policy is not dispatchable: the routing table still decides.
    assert not reg.is_approved_model(model)


@pytest.mark.parametrize("model", ["mystery-model-1", "agy:mystery-model-1", "ollama:llama"])
def test_unknown_family_is_denied(model: str) -> None:
    assert "not allowed" in reg.hard_policy_violation(model)


@pytest.mark.parametrize("model", ["gemini-4-hydrogen-low", "gemini-4-hydrogen-xhigh", "gemini-4-argon-low", "agy:gemini-4-argon-high"])
def test_antigravity_hard_policy_allows_gemini_4(model: str) -> None:
    assert reg.hard_policy_violation(model, reg.HOST_ANTIGRAVITY) is None


def test_policy_is_keyed_by_backend_and_the_host_never_changes_it() -> None:
    hosts = (None, reg.HOST_ANTIGRAVITY, reg.HOST_CLAUDE_CODE, reg.HOST_CLAUDE_DESKTOP, reg.HOST_CODEX,
             "totally-unknown-host")
    for host in hosts:
        assert reg.hard_policy_violation("gemini-4-hydrogen-high", host) is None
        assert reg.hard_policy_violation("vibe:glm-5-3", host) is None
        assert reg.hard_policy_violation("codex:gpt-5-3", host) is None
        assert reg.hard_policy_violation("claude:claude-opus-5-5", host) is None
        assert "not allowed" in reg.hard_policy_violation("vibe:gemini-4-hydrogen-high", host)
        assert "not allowed" in reg.hard_policy_violation("codex:glm-5-3", host)
        assert "not allowed" in reg.hard_policy_violation("mystery-model-1", host)
    # Every known backend parses; an unknown backend still fails closed.
    for ref in ("agy:gemini-4-hydrogen-high", "vibe:glm-5-3", "codex:gpt-5-3", "ollama:llama-3",
                "claude:claude-opus-5-5"):
        assert reg.split_model_ref(ref)[0] == ref.split(":")[0]
    with pytest.raises(reg.ModelRefError):
        reg.split_model_ref("nope:model")
    assert "Unknown dispatch backend" in reg.hard_policy_violation("nope:model")


def test_approved_means_policy_allowed_and_in_active_table(tmp_path: Path) -> None:
    db = tmp_path / "auditor.db"
    add_routing_table(db, APPROVED_TABLE)
    approved_slugs = [
        "gemini-4-hydrogen-medium",
        "gemini-4-hydrogen-high",
        "gemini-4-argon-medium",
        "gemini-4-argon-high",
    ]
    for slug in approved_slugs:
        assert reg.is_approved_model(slug, db_path=db)
        assert reg.is_approved_model(f"agy:{slug}", db_path=db)
    # Allowed by hard policy but not assigned in the active table -> not dispatchable.
    assert reg.hard_policy_violation("gemini-4-hydrogen-xhigh") is None
    assert not reg.is_approved_model("gemini-4-hydrogen-xhigh", db_path=db)
    assert reg.approved_model_slugs(db_path=db) == sorted(approved_slugs)


# --- routing table validation ------------------------------------------------------------------

def test_the_approved_table_is_valid_and_matches_the_user_decision(tmp_path: Path) -> None:
    db = tmp_path / "auditor.db"
    add_routing_table(db, APPROVED_TABLE)
    table = reg.get_active_routing_table(reg.current_host_app(), db)
    assert table.to_dict()["assignments"] == {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:gemini-4-hydrogen-high"],
        "CRITICAL": ["agy:gemini-4-argon-medium"],
        "CATASTROPHIC": ["agy:gemini-4-argon-high"],
    }


@pytest.mark.parametrize("overrides, message", [
    ({"STANDARD": "mystery-model-1"}, "not allowed"),
    ({"ENTRY": "vibe:gemini-4-hydrogen-high"}, "not allowed"),
    ({"CRITICAL": "gemini-4-hydrogen-xhigh"}, "different model line"),
    ({"CATASTROPHIC": "agy:gemini-4-hydrogen-medium"}, "different model line"),
])
def test_invalid_routing_tables_are_rejected(overrides: dict[str, str], message: str) -> None:
    with pytest.raises(RoutingTableError, match=message):
        reg.validate_routing_table(_table(**overrides))


def test_table_missing_a_tier_is_rejected() -> None:
    assignments = dict(BASE_TABLE)
    assignments.pop(RoutingTier.ENTRY)
    with pytest.raises(RoutingTableError, match="misses tiers"):
        reg.validate_routing_table(RoutingTable(host=reg.current_host_app(), version="t", source="T",
                                                assignments=assignments))


# --- tiered routing -----------------------------------------------------------------------------

def test_tiers_resolve_through_table() -> None:
    table = _table()
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=table)
    assert d.selected_model == "gemini-4-hydrogen-high" and d.routing_tier is RoutingTier.STANDARD
    assert d.routing_table_version == "test" and d.backend == "agy"
    d = route_model(ModelRoutingRequest(task_type="FINDING_CLASSIFICATION"), routing_table=table)
    assert d.selected_model == "gemini-4-hydrogen-medium" and d.routing_tier is RoutingTier.ENTRY
    d = route_model(ModelRoutingRequest(task_type="CRITICAL_VERIFICATION", severity="HIGH",
                                        finding_category="DATABASE_INTEGRITY", evidence_gate_status="PASSED"),
                    routing_table=table)
    assert d.selected_model == "gemini-4-argon-medium" and d.is_cross_model_required
    d = route_model(ModelRoutingRequest(task_type="CRITICAL_VERIFICATION", severity="CRITICAL",
                                        finding_category="RCE", evidence_gate_status="PASSED"),
                    routing_table=table)
    assert d.selected_model == "gemini-4-argon-high" and d.routing_tier is RoutingTier.CATASTROPHIC


def test_custom_table_changes_models_without_code_changes() -> None:
    table = _table(STANDARD="gemini-4-hydrogen-xhigh", CRITICAL="gemini-4-argon-high")
    reg.validate_routing_table(table)
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=table)
    assert d.selected_model.value == "gemini-4-hydrogen-xhigh" and d.reasoning_level.value == "xhigh"


def test_disallowed_tier_model_blocks_without_fallback() -> None:
    table = _table(STANDARD="mystery-model-1")  # deliberately not validated
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=table)
    assert d.is_blocked and d.selected_model is None
    assert d.routing_status is RoutingStatus.BLOCKED_MODEL_UNAVAILABLE
    assert "MODEL_POLICY_VIOLATION" in d.blocked_reason


def test_missing_routing_table_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> RoutingTable:
        raise RoutingTableError("no table")

    monkeypatch.setattr(model_policy, "get_active_routing_table", boom)
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"))
    assert d.is_blocked and d.selected_model is None and "ROUTING_TABLE_UNAVAILABLE" in d.blocked_reason


# --- identifiers & attestation ------------------------------------------------------------------

@pytest.mark.parametrize("name, slug", [
    ("Gemini 4 Hydrogen (Medium)", "gemini-4-hydrogen-medium"),
    ("Gemini 4 Argon (High)", "gemini-4-argon-high"),
    ("gemini 3.8 flash (low)", "gemini-3.8-flash-low"),
    ("agy:gemini-4-hydrogen-high", "gemini-4-hydrogen-high"),
    ("Orchestrator (Argon)", None),
    ("", None),
])
def test_canonical_model_slug(name: str, slug: str | None) -> None:
    assert reg.canonical_model_slug(name) == slug


def test_resolve_observed_model_uses_display_and_checks_line() -> None:
    assert reg.resolve_observed_model("gemini-4-hydrogen", "Gemini 4 Hydrogen (Medium)") == "gemini-4-hydrogen-medium"
    assert reg.resolve_observed_model("gemini-4-argon-trial", "Gemini 4 Argon (High)") == "gemini-4-argon-high"
    assert reg.resolve_observed_model("gemini-4-hydrogen", "Gemini 4 Argon (High)") is None  # inconsistent record
    assert reg.resolve_observed_model("gemini-4-hydrogen", None) is None  # effort unknown
    assert reg.resolve_observed_model("gemini-4-argonx", "Gemini 4 Argon (High)") is None  # token boundary


def test_flash_medium_is_no_longer_attested_as_flash_high() -> None:
    """Regression: the old static map read the shared internal id first and attested every
    Flash record (internal id gemini-3.8-flash-n) as Flash High."""
    rec = parse_gen_metadata_blob(_blob(str(uuid.uuid4()), "gemini-3.8-flash-n", "Gemini 3.8 Flash (Medium)"))
    assert rec.canonical_model_id == "gemini-3.8-flash-medium"


def test_attestation_matches_real_agy_record_shapes(tmp_path: Path) -> None:
    conv, d = _conversation(tmp_path, "gemini-4-hydrogen", "Gemini 4 Hydrogen (High)")
    ok = attest_conversation_model(conv, "gemini-4-hydrogen-high", conversations_dir=d)
    assert ok.status == AttestationStatus.RUNTIME_ATTESTED and ok.observed_model == "gemini-4-hydrogen-high"
    effort = attest_conversation_model(conv, "gemini-4-hydrogen-medium", conversations_dir=d)
    assert effort.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH
    conv2, d2 = _conversation(tmp_path, "gemini-4-argon-trial", "Gemini 4 Argon (Medium)")
    assert attest_conversation_model(conv2, "agy:gemini-4-argon-medium", conversations_dir=d2).is_attested


def test_attestation_rejects_inconsistent_record(tmp_path: Path) -> None:
    conv, d = _conversation(tmp_path, "gemini-4-hydrogen", "Gemini 4 Argon (High)")
    res = attest_conversation_model(conv, "gemini-4-argon-high", conversations_dir=d)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH


# --- display-name drift (agy 2026-12-20) ---------------------------------------------------------

# The catalogue lines of the machine the drift was reported on: agy dropped the "4" from its Gemini display names
# and spells Claude's 5.5 as 5-5 in the internal id, so the display slug no longer matches the id's line.
DRIFT_LINES = frozenset({
    "claude-opus-5-5", "claude-sonnet-5-5", "gemini-4-carbon", "gemini-4-hydrogen", "gemini-4-neon",
    "gemini-helium", "gemini-pro-orchestrator", "gemini-pro-orchestrator-neon",
})

# (internal id, display name, requested slug) of every row of the reported table.
DRIFT_ROWS = [
    ("gemini-4-hydrogen", "Gemini 4 Hydrogen (Medium)", "gemini-4-hydrogen-medium"),
    ("gemini-4-hydrogen", "Gemini Hydrogen (Medium)", "gemini-4-hydrogen-medium"),
    ("gemini-4-carbon", "Gemini Carbon (Medium)", "gemini-4-carbon-medium"),
    ("claude-sonnet-5-5-medium", "Claude Sonnet 5.5 (Medium)", "claude-sonnet-5-5-medium"),
    ("claude-opus-5-5-medium", "Claude Opus 5.5 (Medium)", "claude-opus-5-5-medium"),
    ("gemini-4-neon-b", "Gemini 4 Neon (High)", "gemini-4-neon-high"),
]


def _conversation_records(tmp_path: Path, records: list[tuple[str, str]]) -> tuple[str, Path]:
    """A conversation database with one gen_metadata record per (internal id, display name)."""
    conv_id = str(uuid.uuid4())
    conn = sqlite3.connect(tmp_path / f"{conv_id}.db")
    conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
    for idx, (backend_model_id, display) in enumerate(records):
        blob = _blob(conv_id, backend_model_id, display)
        conn.execute("INSERT INTO gen_metadata VALUES (?, ?, ?)", (idx, blob, len(blob)))
    conn.commit()
    conn.close()
    return conv_id, tmp_path


@pytest.mark.parametrize("backend_id, display, requested", DRIFT_ROWS)
def test_attestation_resolves_display_name_drift_from_the_internal_id(
        tmp_path: Path, backend_id: str, display: str, requested: str) -> None:
    """The internal id's catalogue line decides when the display name drifted, and the record attests as requested."""
    conv, d = _conversation(tmp_path, backend_id, display)
    res = attest_conversation_model(conv, requested, conversations_dir=d, known_model_lines=DRIFT_LINES)
    assert res.is_attested and res.status == AttestationStatus.RUNTIME_ATTESTED
    assert res.observed_model == requested


@pytest.mark.parametrize("backend_id, display, requested", [
    ("gemini-4-hydrogen", "Gemini Neon (Medium)", "gemini-4-neon-medium"),          # a different line
    ("claude-sonnet-5-5-high", "Claude Sonnet 5.5 (Medium)", "claude-sonnet-5-5-medium"),  # a different effort
    ("gemini-4-hydrogen-lite", "Gemini 4 Hydrogen (Medium)", "gemini-4-hydrogen-medium"),  # a sibling known line
])
def test_attestation_refuses_drifted_records_that_contradict_the_catalogue(
        tmp_path: Path, backend_id: str, display: str, requested: str) -> None:
    """The second rule never accepts another line, another effort or a sibling line as the requested model."""
    conv, d = _conversation(tmp_path, backend_id, display)
    res = attest_conversation_model(conv, requested, conversations_dir=d,
                                    known_model_lines=DRIFT_LINES | {"gemini-4-hydrogen-lite"})
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH


def test_display_name_drift_needs_the_catalogue(tmp_path: Path) -> None:
    """Without the catalogue there is nothing to take the line from, so the drifted record is not attested."""
    assert reg.resolve_observed_model("gemini-4-hydrogen", "Gemini Hydrogen (Medium)") is None
    conv, d = _conversation(tmp_path, "gemini-4-hydrogen", "Gemini Hydrogen (Medium)")
    res = attest_conversation_model(conv, "gemini-4-hydrogen-medium", conversations_dir=d)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH


def test_a_sibling_known_line_wins_over_the_display_names_line() -> None:
    """The longest known line the internal id belongs to is the line, exactly like the first rule's sibling check."""
    lines = DRIFT_LINES | {"gemini-4-hydrogen-lite"}
    assert reg.resolve_observed_model("gemini-4-hydrogen-lite", "Gemini Hydrogen (Medium)", lines) == \
        "gemini-4-hydrogen-lite-medium"
    # A display name that still names a known line has not drifted: the first rule's rejection stands.
    assert reg.resolve_observed_model("gemini-4-hydrogen-lite", "Gemini 4 Hydrogen (Medium)", lines) is None


def test_a_conversation_that_switched_models_stays_a_mismatch_with_drifted_names(tmp_path: Path) -> None:
    conv, d = _conversation_records(tmp_path, [
        ("gemini-4-hydrogen", "Gemini Hydrogen (Medium)"),
        ("gemini-4-carbon", "Gemini Carbon (Medium)"),
    ])
    res = attest_conversation_model(conv, "gemini-4-hydrogen-medium", conversations_dir=d,
                                    known_model_lines=DRIFT_LINES)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH
    assert "several models" in res.details


def test_the_display_name_parser_alone_keeps_the_drifted_slug() -> None:
    """``canonical_model_slug`` has no catalogue, so it still reads the display name literally; only
    ``resolve_observed_model`` resolves the drift, and nothing else feeds it a display name."""
    assert reg.canonical_model_slug("Gemini Hydrogen (Medium)") == "gemini-hydrogen-medium"
    assert reg.canonical_model_slug("Claude Sonnet 5.5 (Medium)") == "claude-sonnet-5.5-medium"
    assert reg.resolve_observed_model("gemini-4-hydrogen", "Gemini Hydrogen (Medium)", DRIFT_LINES) == \
        "gemini-4-hydrogen-medium"


def test_the_resolved_slug_keeps_the_line_rules_working() -> None:
    """The attested slug is a real slug, so ``same_model_line`` (and the dispatcher's line check) see the line the
    catalogue knows: the display name never reaches them."""
    medium = reg.resolve_observed_model("gemini-4-hydrogen", "Gemini Hydrogen (Medium)", DRIFT_LINES)
    high = reg.resolve_observed_model("gemini-4-hydrogen", "Gemini Hydrogen (High)", DRIFT_LINES)
    assert reg.same_model_line(medium, high)
    assert not reg.same_model_line(medium, "gemini-4-carbon-medium")


# --- an internal id that only adds a version number (agy 2026-12-21) ---------------------------------

# The catalogue of the machine the record was reported on: the Helium line, whose internal id carries a version
# number the catalogue line does not.
HELIUM_LINES = DRIFT_LINES | {"gemini-helium"}


def test_an_internal_id_that_only_adds_a_version_number_is_attested() -> None:
    """agy runs ``gemini-helium-medium`` and records ``gemini-4-helium`` / ``Gemini Helium (Medium)``."""
    assert reg.resolve_observed_model("gemini-4-helium", "Gemini Helium (Medium)", HELIUM_LINES) == \
        "gemini-helium-medium"
    assert reg.resolve_observed_model("gemini-4-helium", "Gemini Helium (High)", HELIUM_LINES) == \
        "gemini-helium-high"
    # The version token may sit anywhere the line's tokens allow, and more than one may be added.
    assert reg.resolve_observed_model("gemini-helium-4", "Gemini Helium (Medium)", HELIUM_LINES) == \
        "gemini-helium-medium"
    assert reg.resolve_observed_model("gemini-4-2-helium", "Gemini Helium (Medium)", HELIUM_LINES) == \
        "gemini-helium-medium"


@pytest.mark.parametrize("backend_id, display", [
    ("gemini-4-helium-lite", "Gemini Helium (Medium)"),   # a non-numeric extra token
    ("gemini-4-neon", "Gemini Helium (Medium)"),          # another line's token
    ("gemini-4-helium-high", "Gemini Helium (Medium)"),   # the id names another effort
])
def test_an_internal_id_with_a_non_numeric_extra_token_is_not_attested(backend_id: str, display: str) -> None:
    """A non-numeric extra token is another line, and an id that names another effort is another model."""
    assert reg.resolve_observed_model(backend_id, display, HELIUM_LINES) is None


def test_a_variant_suffix_is_still_the_first_rules_business() -> None:
    """``gemini-helium-lite`` starts with the display name's line, so the first rule reads it as that line's variant
    (``gemini-4-argon-trial`` is Argon); the catalogue's own sibling line wins when it knows one."""
    assert reg.resolve_observed_model("gemini-helium-lite", "Gemini Helium (Medium)", HELIUM_LINES) == \
        "gemini-helium-medium"
    assert reg.resolve_observed_model("gemini-helium-lite", "Gemini Helium (Medium)",
                                      HELIUM_LINES | {"gemini-helium-lite"}) is None


def test_an_internal_id_that_is_itself_a_known_line_is_not_attested() -> None:
    """The sibling-line rule still holds: an id the catalogue knows is that line, never the display name's line."""
    lines = HELIUM_LINES | {"gemini-4-helium"}
    assert reg.resolve_observed_model("gemini-4-helium", "Gemini Helium (Medium)", lines) is None
    # Without the catalogue the versioned id is not attested either: the rule needs the line it belongs to.
    assert reg.resolve_observed_model("gemini-4-helium", "Gemini Helium (Medium)") is None


def test_attestation_accepts_a_versioned_internal_id(tmp_path: Path) -> None:
    """A real ``gen_metadata`` record of the reported shape attests as the requested catalogue slug."""
    conv, d = _conversation(tmp_path, "gemini-4-helium", "Gemini Helium (Medium)")
    res = attest_conversation_model(conv, "gemini-helium-medium", conversations_dir=d,
                                    known_model_lines=HELIUM_LINES)
    assert res.is_attested and res.status == AttestationStatus.RUNTIME_ATTESTED
    assert res.observed_model == "gemini-helium-medium"
    # The other effort of the line is still another model.
    assert not attest_conversation_model(conv, "gemini-helium-high", conversations_dir=d,
                                         known_model_lines=HELIUM_LINES).is_attested


def test_attestation_still_refuses_a_versioned_id_of_another_line(tmp_path: Path) -> None:
    """``gemini-4-neon`` / ``Gemini Neon (High)`` is another known line, so it is a substitution, not Helium."""
    conv, d = _conversation(tmp_path, "gemini-4-neon", "Gemini Neon (High)")
    res = attest_conversation_model(conv, "gemini-helium-medium", conversations_dir=d,
                                    known_model_lines=HELIUM_LINES)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH


def test_same_line_efforts_are_not_independent(tmp_path: Path) -> None:
    db = tmp_path / "auditor.db"
    add_routing_table(db, APPROVED_TABLE)
    c1, d = _conversation(tmp_path, "gemini-4-hydrogen", "Gemini 4 Hydrogen (High)")
    c2, _ = _conversation(tmp_path, "gemini-4-hydrogen", "Gemini 4 Hydrogen (Medium)")
    c3, _ = _conversation(tmp_path, "gemini-4-argon-trial", "Gemini 4 Argon (Medium)")
    hi = attest_conversation_model(c1, "gemini-4-hydrogen-high", conversations_dir=d)
    med = attest_conversation_model(c2, "gemini-4-hydrogen-medium", conversations_dir=d)
    argon = attest_conversation_model(c3, "gemini-4-argon-medium", conversations_dir=d)
    assert verify_cross_model_independence(hi, med).status == CrossModelStatus.MODEL_INDEPENDENCE_UNVERIFIED
    assert verify_cross_model_independence(hi, argon).status == CrossModelStatus.CROSS_MODEL_VERIFIED

    ok, reason = verification_independence("gemini-4-hydrogen-high", "gemini-4-hydrogen-medium", "RUNTIME_ATTESTED",
                                          primary_attestation_status="RUNTIME_ATTESTED", db_path=db)
    assert not ok and "same model line" in reason
    ok, _ = verification_independence("gemini-4-hydrogen-high", "gemini-4-argon-medium", "RUNTIME_ATTESTED",
                                         primary_attestation_status="RUNTIME_ATTESTED", db_path=db)
    assert ok
    ok, reason = verification_independence("gemini-3.8-flash-high", "gemini-4-argon-medium", "RUNTIME_ATTESTED",
                                         primary_attestation_status="RUNTIME_ATTESTED", db_path=db)
    assert not ok and "not an approved model" in reason


# --- adapter ---------------------------------------------------------------------------------------

def test_adapter_applies_only_the_hard_policy_and_accepts_qualified_refs(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_bytes(b"")
    adapter = AntigravityCliAdapter(executable_override=str(exe))
    cmd = adapter.build_command(prompt="hi", model_id="agy:gemini-4-hydrogen-high")
    assert cmd[cmd.index("--model") + 1] == "gemini-4-hydrogen-high"
    with pytest.raises(ValueError, match="not allowed"):
        adapter.build_command(prompt="hi", model_id="mystery-model-1")
    # The adapter applies only the hard policy: whether a model may run is decided before it, by eligibility and
    # the dispatcher (ADR 0011 sections 4-5, 8). A policy-allowed model outside any table is therefore accepted.
    for allowed in ("gemini-4-hydrogen-xhigh", "gemini-3.8-flash-high"):
        cmd = adapter.build_command(prompt="hi", model_id=allowed)
        assert cmd[cmd.index("--model") + 1] == allowed
    # A ref of another backend never reaches agy, even when that backend's policy allows the family.
    with pytest.raises(ValueError):
        adapter.build_command(prompt="hi", model_id="ollama:gemini-4-hydrogen-high")


def test_backend_discovery_reports_extension_point() -> None:
    backends = {b.backend: b for b in reg.discover_dispatch_backends()}
    assert set(backends) == {"agy", "vibe"}
    assert backends["vibe"].available is False and "NOT_IMPLEMENTED" in backends["vibe"].detail


# --- regressions from the independent Argon review (2026-11-15) ---------------------------------

@pytest.mark.parametrize("backend, display", [
    (None, "Gemini 4 Argon (High)"),                     # missing internal id
    ("gemini-4-argon-trial", None),                      # missing display name
    ("gemini-4-hydrogen", "Gemini 4 Hydrogen"),          # display without effort
    ("gemini-4-argon-high", "Gemini 4 Hydrogen"),        # unparsable display must not fall back to internal id
    ("gemini-4-hydrogen", "gemini-4-hydrogen"),          # effort-less slug as display
    ("gemini-4-hydrogen-low", "Gemini 4 Hydrogen (High)"),  # internal effort contradicts display
])
def test_resolve_observed_model_fails_closed(backend: str | None, display: str | None) -> None:
    assert reg.resolve_observed_model(backend, display) is None


def test_attestation_refuses_record_of_another_conversation(tmp_path: Path) -> None:
    conv_id = str(uuid.uuid4())
    db = tmp_path / f"{conv_id}.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
    blob = _blob(str(uuid.uuid4()), "gemini-4-hydrogen", "Gemini 4 Hydrogen (High)")
    conn.execute("INSERT INTO gen_metadata VALUES (0, ?, ?)", (blob, len(blob)))
    conn.commit()
    conn.close()
    res = attest_conversation_model(conv_id, "gemini-4-hydrogen-high", conversations_dir=tmp_path)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_INCOMPLETE


def test_same_model_line_is_conservative() -> None:
    assert reg.same_model_line("Gemini 4 Hydrogen (High)", "gemini-4-hydrogen-medium")
    assert reg.same_model_line("", "gemini-4-argon-medium")
    assert reg.same_model_line(None, None)
    assert reg.same_model_line("gemini-4-hydrogen-ultra", "gemini-4-hydrogen-high")
    assert not reg.same_model_line("gemini-4-hydrogen-high", "gemini-4-argon-high")


def test_independence_fails_closed_on_unnormalisable_observed_model(tmp_path: Path) -> None:
    conv, d = _conversation(tmp_path, "gemini-4-argon-trial", "Gemini 4 Argon (Medium)")
    argon = attest_conversation_model(conv, "gemini-4-argon-medium", conversations_dir=d)
    blank = argon.__class__(**{**argon.to_dict(), "observed_model": ""})
    assert verify_cross_model_independence(blank, argon).status == CrossModelStatus.MODEL_INDEPENDENCE_UNVERIFIED


def test_the_host_environment_variable_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_HOST_APP", "totally-unknown-host")
    assert reg.current_host_app() == reg.HOST_AGIMAESTRO
    # No approved table: the program refuses to route instead of using a table written by hand (ADR 0011 §8).
    with pytest.raises(RoutingTableError, match="models setup"):
        reg.get_active_routing_table(db_path=tmp_path / "none.db")
    assert reg.hard_policy_violation("gemini-4-hydrogen-high") is None
    assert "not allowed" in reg.hard_policy_violation("mystery-model-1")


def test_an_explicit_unknown_host_fails_closed(tmp_path: Path) -> None:
    """A host with no table is never silently replaced by the installation's table (fail closed)."""
    with pytest.raises(RoutingTableError, match="No measured routing table"):
        reg.get_active_routing_table("totally-unknown-host", tmp_path / "none.db")
    assert reg.is_approved_model("gemini-4-hydrogen-high", "totally-unknown-host", tmp_path / "none.db") is False


def test_wildcard_family_is_not_a_model_family() -> None:
    """``"*"`` is the policy token for "any known family", never a family a backend may report."""
    assert "not allowed" in reg.hard_policy_violation("ollama:llama-3", family="*")
    assert "not allowed" in reg.hard_policy_violation("ollama:llama-3", family="")
    assert reg.hard_policy_violation("ollama:llama-3", family="mistral") is None


@pytest.mark.parametrize("bad", ["ollama:llama", ""])
def test_malformed_table_entry_blocks_instead_of_raising(bad: str) -> None:
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), routing_table=_table(STANDARD=bad))
    assert d.is_blocked and d.selected_model is None and d.routing_status is RoutingStatus.BLOCKED_MODEL_UNAVAILABLE


def test_no_module_names_a_model() -> None:
    """No module of the package names a model, ``model_registry.py`` and ``model_policy.py`` included: the routing
    table is measured, never written by hand (ADR 0011 §8)."""
    pkg_dir = Path(reg.__file__).resolve().parent
    offenders = [
        str(p.relative_to(pkg_dir))
        for p in sorted(pkg_dir.rglob("*.py"))
        if "argon" in p.read_text(encoding="utf-8").lower()
    ]
    assert offenders == []
