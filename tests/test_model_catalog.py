"""Phase 1 of dynamic model routing: backend model catalogue, change detection, table health,
catalogue-aware attestation and the read-only ``agimaestro_models_overview`` MCP tool."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher, TOOL_DEFINITIONS, validate_strict_schema  # noqa: E402
from agi_maestro.model_attestation import AttestationStatus, attest_conversation_model  # noqa: E402
from agi_maestro.model_registry import current_host_app, resolve_observed_model  # noqa: E402

LISTING = """Fetching available models...
gemini-4-argon-medium\tGemini 4 Argon (Medium)
gemini-4-argon-high\tGemini 4 Argon (High)
gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)
gemini-4-hydrogen-medium\tGemini 4 Hydrogen (Medium)
gemini-3.8-flash-high\tGemini 3.8 Flash (High)
claude-opus-5-5-high\tClaude Opus 5.5 (High)
gemini-pro-orchestrator-g1-pro\tOrchestrator (Argon)
not a valid slug!!\tJunk
"""

# The table the health and overview tests use: an explicit, approved table. Nothing is built in any more (ADR 0011 §8).
TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": ["agy:gemini-4-argon-medium"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    return path


def _rows(db: Path, table: str) -> int:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def test_migration_007_creates_catalog_tables(db: Path) -> None:
    conn = sqlite3.connect(db)
    try:
        versions = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert 7 in versions
    assert {"model_catalog_snapshots", "model_catalog_state"} <= tables


def test_parse_listing_is_strict_sorted_and_deduplicated() -> None:
    entries = cat.parse_agy_models_listing(LISTING + "gemini-4-argon-high\tGemini 4 Argon (High)\n")
    slugs = [e.slug for e in entries]
    assert slugs == sorted(slugs) and len(slugs) == len(set(slugs)) == 7
    assert "not" not in slugs and all(" " not in s for s in slugs)
    assert dict((e.slug, e.display_name) for e in entries)["gemini-4-hydrogen-high"] == "Gemini 4 Hydrogen (High)"


def test_sync_initial_unchanged_changed(db: Path) -> None:
    first = cat.sync_catalog(db, listing=LISTING)
    assert first["status"] == "INITIAL" and first["model_count"] == 7
    again = cat.sync_catalog(db, listing=LISTING)
    assert again["status"] == "UNCHANGED" and again["snapshot_id"] == first["snapshot_id"]
    assert _rows(db, "model_catalog_snapshots") == 1

    changed_listing = LISTING.replace("gemini-4-argon-high\tGemini 4 Argon (High)\n", "") + "gemini-4-hydrogen-xhigh\tGemini 4 Hydrogen (XHigh)\n"
    changed = cat.sync_catalog(db, listing=changed_listing)
    assert changed["status"] == "CHANGED" and changed["snapshot_id"] != first["snapshot_id"]
    assert changed["diff"]["added"] == ["gemini-4-hydrogen-xhigh"]
    assert changed["diff"]["removed"] == ["gemini-4-argon-high"]
    assert _rows(db, "model_catalog_snapshots") == 2


def test_removed_table_model_makes_table_stale(db: Path) -> None:
    _active_table(db, TABLE)
    assert cat.routing_table_health(db)["status"] == "UNKNOWN"
    cat.sync_catalog(db, listing=LISTING)
    assert cat.routing_table_health(db)["status"] == "HEALTHY"
    cat.sync_catalog(db, listing=LISTING.replace("gemini-4-argon-high\tGemini 4 Argon (High)\n", ""))
    health = cat.routing_table_health(db)
    assert health["status"] == "STALE" and health["missing_models"] == ["gemini-4-argon-high"]


def _discovery_snapshot(db: Path, models: list[tuple[str, str]]) -> None:
    """One stored discovery snapshot with every model ACTIVE (the family comes from the backend, not the alias)."""
    from agi_maestro import discovery
    from agi_maestro.backends.base import Discovery, Eligibility, EligibilityRow, ModelInfo, canonical_line

    infos = [ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family,
                       line=canonical_line(ref.partition(":")[2])) for ref, family in models]
    snapshot = discovery.Snapshot(
        taken_at="2026-11-27T12:00:00.000000Z",
        host=discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=1, gpus=[], data_dir="C:/x"),
        discoveries=[Discovery(backend=backend, installed=True, logged_in=True)
                     for backend in sorted({m.backend for m in infos})],
        models=infos,
        eligibility=[EligibilityRow(ref=m.ref, state=Eligibility.ACTIVE, reason=None, detail="") for m in infos],
    )
    discovery.save_snapshot(db, snapshot)


def test_health_checks_non_agy_candidates_against_the_discovery_snapshot(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING)
    _discovery_snapshot(db, [("agy:gemini-4-hydrogen-high", "gemini"), ("vibe:zai-glm-5-3-flash", "glm")])
    assignments = {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"],
        "CRITICAL": ["agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"],
        "CATASTROPHIC": ["agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"],
    }
    evidence = {"engine": "v2", "candidates": {"vibe:zai-glm-5-3-flash": {"family": "glm"}}}
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES('RT-v2', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')",
            (current_host_app(), json.dumps(assignments), json.dumps(evidence)),
        )
        conn.commit()
    health = cat.routing_table_health(db)
    assert health["status"] == "HEALTHY"
    standard = next(tier for tier in health["tiers"] if tier["tier"] == "STANDARD")
    alias = next(c for c in standard["candidates"] if c["ref"] == "vibe:zai-glm-5-3-flash")
    # the alias is offered by the discovery snapshot, and its family comes from there (not from the slug prefix)
    assert alias["in_catalog"] is True and alias["family"] == "glm" and alias["policy_violation"] is None
    # the alias disappears from the snapshot: the table is stale, never silently healthy
    _discovery_snapshot(db, [("agy:gemini-4-hydrogen-high", "gemini")])
    health = cat.routing_table_health(db)
    assert health["status"] == "STALE" and "vibe:zai-glm-5-3-flash" in health["missing_models"]


def test_sync_errors_are_recorded_without_losing_last_snapshot(db: Path) -> None:
    ok = cat.sync_catalog(db, listing=LISTING)

    def failing_runner(*_a: Any, **_k: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Error: sign-in required")

    err = cat.sync_catalog(db, runner=failing_runner, executable=__file__)
    assert err["status"] == "ERROR" and "sign-in required" in err["error"]
    err2 = cat.sync_catalog(db, listing="Fetching available models...\n")
    assert err2["status"] == "ERROR" and err2["consecutive_errors"] == 2
    state = cat.catalog_state(db)
    assert state["last_snapshot_id"] == ok["snapshot_id"] and state["consecutive_errors"] == 2
    assert cat.sync_catalog(db, listing=LISTING)["status"] == "UNCHANGED"
    assert cat.catalog_state(db)["consecutive_errors"] == 0


def test_runner_is_invoked_without_shell(db: Path) -> None:
    seen: dict[str, Any] = {}

    def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"], seen["kw"] = cmd, kw
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=LISTING, stderr="")

    assert cat.sync_catalog(db, runner=runner, executable=__file__)["status"] == "INITIAL"
    assert seen["cmd"][1:] == ["models"] and seen["kw"]["shell"] is False


def test_overview_marks_policy_and_tiers_and_never_runs_cli(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cat.sync_catalog(db, listing=LISTING)
    _active_table(db, TABLE)
    monkeypatch.setattr(cat, "run_agy_models", lambda **_k: pytest.fail("overview must not run the backend CLI"))
    before = _rows(db, "model_catalog_snapshots")
    view = cat.catalog_overview(db)
    models = {m["slug"]: m for m in view["catalog"]["models"]}
    assert models["gemini-4-hydrogen-high"]["tier"] == "STANDARD"
    assert models["gemini-4-hydrogen-high"]["dispatch_allowed_by_policy"] is True
    # Owner decision 2026-11-27: no model is denied by name, so Flash, orchestrator and agy's Claude models are
    # allowed by the hard policy; they are simply not assigned in the routing table.
    for allowed in ("gemini-3.8-flash-high", "claude-opus-5-5-high", "gemini-pro-orchestrator-g1-pro"):
        assert models[allowed]["dispatch_allowed_by_policy"] is True and models[allowed]["tier"] is None
    assert view["table_health"]["status"] == "HEALTHY"
    assert _rows(db, "model_catalog_snapshots") == before


def test_overview_denies_a_family_the_backend_may_not_run(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING + "deepseek-v4-flash\tDeepSeek V4 Flash\n")
    models = {m["slug"]: m for m in cat.catalog_overview(db)["catalog"]["models"]}
    assert models["deepseek-v4-flash"]["dispatch_allowed_by_policy"] is False
    assert models["deepseek-v4-flash"]["probe"] is None


def test_the_overview_names_the_discovered_models_when_agy_is_not_installed(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No `agy` snapshot and no `agy` executable is not "0 models, never synced": the discovery lists vibe's models."""
    from agi_maestro import cli

    _discovery_snapshot(db, [("vibe:zai-glm-5-3-flash", "glm"), ("vibe:deepseek-v4-flash", "deepseek")])
    monkeypatch.setattr(cat, "agy_executable", lambda: None)

    view = cat.catalog_overview(db)
    assert view["catalog"]["last_status"] == "NOT_INSTALLED"
    assert view["catalog"]["discovered"] == {"vibe": 2}

    text = cli._format_models_overview(view)
    assert "vibe: 2 model(s)" in text
    assert "NEVER_SYNCED" not in text


def test_catalogue_lines_disambiguate_sibling_lines(db: Path, tmp_path: Path) -> None:
    cat.sync_catalog(db, listing=LISTING + "gemini-4-hydrogen-lite-high\tGemini 4 Hydrogen Lite (High)\n")
    lines = cat.known_model_lines(db)
    assert {"gemini-4-hydrogen", "gemini-4-hydrogen-lite", "gemini-4-argon"} <= lines
    assert resolve_observed_model("gemini-4-hydrogen-lite", "Gemini 4 Hydrogen (High)") == "gemini-4-hydrogen-high"
    assert resolve_observed_model("gemini-4-hydrogen-lite", "Gemini 4 Hydrogen (High)", lines) is None

    # End to end through attestation.
    from test_model_registry import _blob  # reuse protobuf fixture

    conv = str(uuid.uuid4())
    conn = sqlite3.connect(tmp_path / f"{conv}.db")
    conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
    blob = _blob(conv, "gemini-4-hydrogen-lite", "Gemini 4 Hydrogen (High)")
    conn.execute("INSERT INTO gen_metadata VALUES (0, ?, ?)", (blob, len(blob)))
    conn.commit()
    conn.close()
    res = attest_conversation_model(conv, "gemini-4-hydrogen-high", conversations_dir=tmp_path, known_model_lines=lines)
    assert not res.is_attested and res.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH


def test_known_model_lines_tolerates_missing_catalog(tmp_path: Path) -> None:
    assert cat.known_model_lines(None) is None
    assert cat.known_model_lines(tmp_path / "missing" / "auditor.db") is None


def test_the_catalogue_keeps_drifted_display_names_and_its_lines(db: Path) -> None:
    """agy's new display names are stored as they are; the lines come from the slugs, so attestation still has the
    catalogue it needs (a display name is never parsed to build a line)."""
    cat.sync_catalog(db, listing=LISTING + "gemini-4-hydrogen-medium\tGemini Hydrogen (Medium)\n")
    lines = cat.known_model_lines(db)
    assert "gemini-4-hydrogen" in lines
    assert resolve_observed_model("gemini-4-hydrogen", "Gemini Hydrogen (Medium)", lines) == \
        "gemini-4-hydrogen-medium"
    models = {m["slug"]: m for m in cat.catalog_overview(db)["catalog"]["models"]}
    assert models["gemini-4-hydrogen-medium"]["display_model_name"] == "Gemini Hydrogen (Medium)"


def test_models_overview_tool_contract(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING)
    d = AuditorMCPDispatcher(db_path=db, app_home=db.parent.parent)
    out = d.call_tool("agimaestro_models_overview", {"include_models": False})
    spec = next(t for t in TOOL_DEFINITIONS if t["name"] == "agimaestro_models_overview")
    validate_strict_schema(out, spec["outputSchema"], "output")
    assert "models" not in out["catalog"] and out["catalog"]["model_count"] == 7
    with pytest.raises(ValueError):
        d.call_tool("agimaestro_models_overview", {"refresh": True})


# --- regressions from the independent Argon review of Phase 1 ---------------------------------

def test_banner_lines_never_become_models(db: Path) -> None:
    banners = "No models available\nAvailable models:\nDone\nPlease sign in to continue\nAGY:Gemini-X\tShouty\n"
    assert cat.parse_agy_models_listing(banners) == []
    ok = cat.sync_catalog(db, listing=LISTING)
    res = cat.sync_catalog(db, listing=banners)
    assert res["status"] == "ERROR" and cat.latest_snapshot(db)["snapshot_id"] == ok["snapshot_id"]


def test_rapid_a_b_a_changes_do_not_collide(db: Path) -> None:
    other = LISTING + "gemini-4-hydrogen-xhigh\tGemini 4 Hydrogen (XHigh)\n"
    a1 = cat.sync_catalog(db, listing=LISTING)
    b = cat.sync_catalog(db, listing=other)
    a2 = cat.sync_catalog(db, listing=LISTING)
    assert [a1["status"], b["status"], a2["status"]] == ["INITIAL", "CHANGED", "CHANGED"]
    assert len({a1["snapshot_id"], b["snapshot_id"], a2["snapshot_id"]}) == 3
    assert cat.latest_snapshot(db)["snapshot_id"] == a2["snapshot_id"] == cat.catalog_state(db)["last_snapshot_id"]


def test_read_helpers_never_create_files_and_tolerate_old_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing" / "auditor.db"
    assert cat.known_model_lines(missing) is None and cat.latest_snapshot(missing) is None
    assert not missing.parent.exists()
    old = tmp_path / "v6.db"
    conn = sqlite3.connect(old)
    conn.execute("CREATE TABLE projects (project_key TEXT)")
    conn.commit()
    conn.close()
    assert cat.latest_snapshot(old) is None and cat.catalog_state(old) is None
    # No measured table either: the read helper reports it instead of raising (ADR 0011 §8).
    assert cat.routing_table_health(old)["status"] == "INVALID"
    # The answer depends on `agy` being installed, so the test says it instead of asking this computer.
    monkeypatch.setattr(cat, "agy_executable", lambda: "agy")
    assert cat.catalog_overview(old)["catalog"]["last_status"] == "NEVER_SYNCED"
    monkeypatch.setattr(cat, "agy_executable", lambda: None)
    assert cat.catalog_overview(old)["catalog"]["last_status"] == "NOT_INSTALLED"


def test_invalid_timeout_is_recorded_as_error(db: Path) -> None:
    res = cat.sync_catalog(db, executable=__file__, timeout_seconds=-1)
    assert res["status"] == "ERROR" and "Invalid timeout" in res["error"]


def test_runner_decodes_utf8(db: Path) -> None:
    seen: dict[str, Any] = {}

    def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen.update(kw)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=LISTING, stderr="")

    cat.sync_catalog(db, runner=runner, executable=__file__)
    assert seen["encoding"] == "utf-8" and seen["errors"] == "replace"


# --- table health: policy violations and unconfirmed candidates --------------------------------------

_ALIAS_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:zai-glm-5-3-flash"],
    "CRITICAL": ["agy:gemini-4-argon-medium", "vibe:zai-glm-5-3-flash"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high", "vibe:zai-glm-5-3-flash"],
}
_ALIAS_EVIDENCE = {"engine": "v2", "candidates": {"vibe:zai-glm-5-3-flash": {"family": "glm"}}}


def _active_table(db: Path, assignments: dict[str, Any], evidence: dict[str, Any] | None = None) -> None:
    with connect(db) as conn:
        conn.execute("DELETE FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (current_host_app(),))
        conn.execute(
            "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json, "
            "created_at, decided_at, decided_by) VALUES('RT-v2', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')",
            (current_host_app(), json.dumps(assignments), json.dumps(evidence or {})),
        )
        conn.commit()


def _alias_candidate(health: dict[str, Any]) -> dict[str, Any]:
    standard = next(tier for tier in health["tiers"] if tier["tier"] == "STANDARD")
    return next(c for c in standard["candidates"] if c["ref"] == "vibe:zai-glm-5-3-flash")


def test_health_is_invalid_when_a_candidate_violates_the_policy(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING)
    # The snapshot resolves the alias as an unknown family: the hard policy denies it, so the table is invalid.
    _discovery_snapshot(db, [("agy:gemini-4-hydrogen-high", "gemini"), ("vibe:zai-glm-5-3-flash", "unknown")])
    _active_table(db, _ALIAS_TABLE, _ALIAS_EVIDENCE)
    health = cat.routing_table_health(db)
    assert health["status"] == "INVALID"
    alias = _alias_candidate(health)
    assert alias["family"] == "unknown" and "not allowed" in alias["policy_violation"]


def test_health_is_unknown_when_a_candidate_cannot_be_confirmed(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING)  # no discovery snapshot: the alias cannot be checked at all
    _active_table(db, _ALIAS_TABLE, _ALIAS_EVIDENCE)
    health = cat.routing_table_health(db)
    assert health["status"] == "UNKNOWN"
    alias = _alias_candidate(health)
    assert alias["in_catalog"] is None and alias["policy_violation"] is None


def test_health_is_stale_when_the_discovery_snapshot_drops_a_candidate(db: Path) -> None:
    # No agy catalogue at all, but a discovery snapshot that no longer lists the alias: stale, never unknown.
    _discovery_snapshot(db, [("agy:gemini-4-hydrogen-high", "gemini")])
    _active_table(db, _ALIAS_TABLE, _ALIAS_EVIDENCE)
    health = cat.routing_table_health(db)
    assert health["status"] == "STALE" and "vibe:zai-glm-5-3-flash" in health["missing_models"]


def test_health_is_invalid_when_the_snapshot_breaks_cross_family_independence(db: Path) -> None:
    cat.sync_catalog(db, listing=LISTING)
    assignments = {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["vibe:zai-glm-5-3-flash"],
        "CRITICAL": ["vibe:deepseek-v4-flash", "vibe:zai-glm-5-3-high"],
        "CATASTROPHIC": ["vibe:deepseek-v4-flash", "vibe:zai-glm-5-3-high"],
    }
    evidence = {"engine": "v2", "candidates": {
        "vibe:zai-glm-5-3-flash": {"family": "glm"},
        "vibe:zai-glm-5-3-high": {"family": "glm"},
        "vibe:deepseek-v4-flash": {"family": "deepseek"},
    }}
    _active_table(db, assignments, evidence)
    models = [("agy:gemini-4-hydrogen-medium", "gemini"), ("vibe:zai-glm-5-3-flash", "glm"),
              ("vibe:zai-glm-5-3-high", "glm"), ("vibe:deepseek-v4-flash", "deepseek")]
    _discovery_snapshot(db, models)
    assert cat.routing_table_health(db)["status"] == "HEALTHY"
    # The snapshot now resolves the DeepSeek verifier as the STANDARD candidate's own family. The only verifier of
    # another family left is on the STANDARD candidate's line, so no candidate can verify independently: the table
    # is invalid even though every candidate is still offered and allowed.
    _discovery_snapshot(db, [*models[:3], ("vibe:deepseek-v4-flash", "glm")])
    health = cat.routing_table_health(db)
    assert health["status"] == "INVALID" and "another family" in health["detail"]
