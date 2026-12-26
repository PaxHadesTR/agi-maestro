"""Check ids, subcategories and the run's profile (ADR 0014 §2, §5 and §7).

``validate_finding_item`` takes the category from the check and keeps the model's own label as the subcategory;
``run_check_ids`` reads the profile a run recorded; the fingerprint no longer carries the category, so a row written
before the change is found through ``legacy_finding_fingerprint``; migration 14 adds the columns and backfills them.
The auto-approval policy matches the category, the subcategory and the check id, so a policy written before the change
neither loosens nor tightens.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy as ap  # noqa: E402
from agi_maestro import ci_check  # noqa: E402
from agi_maestro import cli  # noqa: E402
from agi_maestro.audit_catalog import resolve_profile  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    compute_finding_fingerprint,
    connect,
    find_finding_by_fingerprint,
    initialize,
    legacy_finding_fingerprint,
    run_check_ids,
    schema_version,
    validate_finding_item,
)
from agi_maestro.primary_lenses import merge_lens_findings  # noqa: E402
from dispatch_fakes import agy_backend, install_dispatcher, vibe_backend  # noqa: E402
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_simple_approval_ci_and_tests import _github_repo  # noqa: E402


def _finding_item(**overrides: Any) -> dict[str, Any]:
    """A minimal candidate finding that passes ``validate_finding_item``."""
    item: dict[str, Any] = {
        "finding_id": "F-CHK-1",
        "fingerprint": "fp-chk-1",
        "title": "Charge accepts a negative amount",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "evidence": "def charge(amount): return amount",
        "impact": "A refund can be triggered through the charge path.",
        "recommendation": "Reject amount <= 0 before the charge.",
    }
    item.update(overrides)
    return item


def _lens_finding(**overrides: Any) -> dict[str, Any]:
    """A candidate as one pass reports it: a place, a check and the model's own label."""
    item: dict[str, Any] = {
        "finding_id": "F-MERGE-1",
        "fingerprint": "fingerprint-a",
        "title": "Charge accepts a negative amount",
        "category": "bugs",
        "check_id": "BUG-LOGIC",
        "subcategory": "LOGIC",
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "file_path": "src/payment.py",
        "symbol": "charge",
        "line_start": 1,
        "line_end": 4,
        "evidence": "def charge(amount): return amount",
        "impact": "A refund can be triggered through the charge path.",
        "recommendation": "Reject amount <= 0 before the charge.",
    }
    item.update(overrides)
    return item


def _policy(**overrides: Any) -> dict[str, Any]:
    """A validated policy, built the way the existing policy tests build one."""
    return ap.validate_policy({**ap.DEFAULT_POLICY, "allow_single_model_verification": True, **overrides})


def _policy_finding(**overrides: Any) -> dict[str, Any]:
    """A verified finding whose category is the check's and whose label is the subcategory."""
    item: dict[str, Any] = {
        "category": "security",
        "subcategory": "INJECTION",
        "check_id": "SEC-INJECTION",
        "severity": "MEDIUM",
        "file_path": "src/payment.py",
        "model_independent": 1,
    }
    item.update(overrides)
    return item


# --- validate_finding_item --------------------------------------------------------------------------------------


def test_a_known_check_id_sets_the_category_and_keeps_the_label() -> None:
    validated = validate_finding_item(
        _finding_item(check_id="SEC-INJECTION", category="V7"), 0, allowed_check_ids={"SEC-INJECTION"}
    )
    assert validated["check_id"] == "SEC-INJECTION"
    assert validated["category"] == "security"
    assert validated["subcategory"] == "V7"


def test_an_unknown_or_missing_check_id_is_refused() -> None:
    with pytest.raises(RuntimeError, match="unknown check_id"):
        validate_finding_item(_finding_item(check_id="SEC-NOPE"), 0, allowed_check_ids={"SEC-INJECTION"})
    with pytest.raises(RuntimeError, match="check_id"):
        validate_finding_item(_finding_item(), 0, allowed_check_ids={"SEC-INJECTION"})


def test_without_a_profile_the_check_id_is_legacy_and_the_category_is_required() -> None:
    validated = validate_finding_item(_finding_item(category="V7"), 0, allowed_check_ids=None)
    assert validated["check_id"] == "LEGACY"
    assert validated["category"] == "V7"
    with pytest.raises(RuntimeError, match="category"):
        validate_finding_item(_finding_item(), 0, allowed_check_ids=None)


def test_a_sent_subcategory_wins_over_the_category() -> None:
    validated = validate_finding_item(
        _finding_item(check_id="SEC-INJECTION", category="V7", subcategory="INJECTION"),
        0,
        allowed_check_ids={"SEC-INJECTION"},
    )
    assert validated["subcategory"] == "INJECTION"


def test_run_check_ids_is_none_without_a_profile_and_the_standard_ids_with_one(tmp_path: Path) -> None:
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id='RUN-OLD'").fetchone()
        assert run_check_ids(row) is None
        conn.execute("UPDATE audit_runs SET profile='standard' WHERE run_id='RUN-OLD'")
        conn.commit()
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id='RUN-OLD'").fetchone()
        ids = run_check_ids(row)
    # Only the checks a model runs: the program's own TEST-CI is never a model's to claim.
    assert ids is not None and len(ids) == 15
    assert {"SEC-INJECTION", "BUG-LOGIC", "TEST-REAL-SERVICES"} <= ids
    assert "TEST-CI" not in ids


# --- fingerprints -----------------------------------------------------------------------------------------------


def test_a_short_model_fingerprint_falls_back_to_the_location_seed() -> None:
    base = {"fingerprint": "ab", "file_path": "src/payment.py", "symbol": "charge",
            "title": "Charge accepts a negative amount"}
    assert compute_finding_fingerprint("p2", {**base, "category": "V7"}) == compute_finding_fingerprint(
        "p2", {**base, "category": "INJECTION"}
    )


def test_a_long_model_fingerprint_keeps_the_documented_formula() -> None:
    item = {"fingerprint": "Charge-Negative-Amount", "file_path": "src/payment.py", "symbol": "charge",
            "title": "Charge accepts a negative amount"}
    expected = hashlib.sha256("p2:charge-negative-amount".encode("utf-8")).hexdigest()[:32]
    assert compute_finding_fingerprint("p2", item) == expected
    # A fingerprint that already looks like a hex digest is kept, truncated to the stored width.
    hex_fp = "0123456789abcdef0123456789abcdef0123456789abcdef"
    assert compute_finding_fingerprint("p2", {**item, "fingerprint": hex_fp}) == hex_fp[:32]


def test_find_finding_by_fingerprint_falls_back_to_the_legacy_seed(tmp_path: Path) -> None:
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    item = {"fingerprint": "ab", "category": "security", "subcategory": "V7",
            "file_path": "src/payment.py", "symbol": "charge", "title": "Charge accepts a negative amount"}
    legacy = legacy_finding_fingerprint("p2", item)
    assert legacy != compute_finding_fingerprint("p2", item)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity, "
            "confidence, evidence, impact, recommendation) VALUES('F-LEGACY', 'p2', 'RUN-OLD', ?, ?, 'V7', 'HIGH', "
            "'CONFIRMED', 'def charge(amount): return amount', 'A refund can be triggered.', "
            "'Reject amount <= 0.')",
            (legacy, "Charge accepts a negative amount"),
        )
        conn.commit()
        row = find_finding_by_fingerprint(conn, "p2", item)
        assert row is not None and row["finding_id"] == "F-LEGACY" and row["fingerprint"] == legacy
        # A different defect has neither fingerprint stored: nothing is matched.
        assert find_finding_by_fingerprint(conn, "p2", {**item, "title": "Charge logs the card number"}) is None


# --- migration 14 -----------------------------------------------------------------------------------------------


def test_migration_14_adds_check_ids_subcategories_and_the_run_profile(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    # A schema-13 database: the columns migration 14 adds are dropped again and the version is rewound, so the
    # upgrade has to add them and backfill them.
    with connect(db_path) as conn:
        for table in ("findings", "candidate_findings"):
            conn.execute(f"ALTER TABLE {table} DROP COLUMN check_id")
            conn.execute(f"ALTER TABLE {table} DROP COLUMN subcategory")
        conn.execute("ALTER TABLE audit_runs DROP COLUMN profile")
        conn.execute("ALTER TABLE audit_runs DROP COLUMN profile_hash")
        conn.execute("PRAGMA user_version = 13")
        conn.commit()
    assert schema_version(db_path) == 13
    with connect(db_path) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p2', 'P2', '/repo/p2', 'ag-p2')")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-13', 'p2', 'COMPLETED')")
        conn.execute(
            "INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity, "
            "confidence, evidence, impact, recommendation) VALUES('F-13', 'p2', 'RUN-13', 'fp-13', "
            "'Charge accepts a negative amount', 'V7', 'HIGH', 'CONFIRMED', 'def charge(amount): return amount', "
            "'A refund can be triggered.', 'Reject amount <= 0.')"
        )
        conn.execute(
            "INSERT INTO candidate_findings(candidate_id, candidate_finding_id, run_id, project_key, snapshot_id, "
            "base_commit_sha, fingerprint, title, category, severity, confidence, evidence, impact, recommendation) "
            "VALUES('C-13', 'F-13', 'RUN-13', 'p2', 'snap-13', 'abc', 'fp-13', "
            "'Charge accepts a negative amount', 'V7', 'HIGH', 'CONFIRMED', 'def charge(amount): return amount', "
            "'A refund can be triggered.', 'Reject amount <= 0.')"
        )
        conn.commit()

    out = initialize(db_path, backup=False)
    # Migration 14 adds the columns; migration 15 (the evidence class) and migration 16 (the resolved profile) run
    # after it on the same upgrade.
    # Every later migration runs on the same upgrade.
    from agi_maestro.db import SCHEMA_VERSION

    assert [migration["version"] for migration in out["applied"]] == list(range(14, SCHEMA_VERSION + 1))

    with connect(db_path) as conn:
        for table in ("findings", "candidate_findings"):
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            assert {"check_id", "subcategory"} <= columns
            row = conn.execute(f"SELECT check_id, subcategory, category FROM {table}").fetchone()
            assert row["check_id"] == "LEGACY"
            assert row["subcategory"] == "V7" == row["category"]
        run_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_runs)")}
        assert {"profile", "profile_hash"} <= run_columns


# --- merging the passes -----------------------------------------------------------------------------------------


def test_passes_with_the_same_check_id_merge() -> None:
    first = _lens_finding()
    second = _lens_finding(finding_id="F-MERGE-2", fingerprint="fingerprint-b", line_start=3, line_end=6)
    merged = merge_lens_findings([("security", [first]), ("reliability", [second])])
    assert len(merged) == 1


def test_the_same_check_with_different_subcategories_stays_apart() -> None:
    first = _lens_finding(check_id="SEC-INJECTION", subcategory="SQL_INJECTION")
    second = _lens_finding(finding_id="F-MERGE-2", fingerprint="fingerprint-b", check_id="SEC-INJECTION",
                           subcategory="PATH_TRAVERSAL", line_start=3, line_end=6)
    merged = merge_lens_findings([("security", [first]), ("security", [second])])
    assert len(merged) == 2


def test_passes_with_different_checks_and_subcategories_stay_apart() -> None:
    first = _lens_finding(check_id="BUG-LOGIC", subcategory="LOGIC")
    second = _lens_finding(finding_id="F-MERGE-2", fingerprint="fingerprint-b", check_id="BUG-DATA",
                           subcategory="DATA", line_start=3, line_end=6)
    merged = merge_lens_findings([("correctness", [first]), ("reliability", [second])])
    assert len(merged) == 2


def test_passes_with_different_checks_but_the_same_subcategory_merge() -> None:
    first = _lens_finding(check_id="BUG-LOGIC", subcategory="DATA_INTEGRITY")
    second = _lens_finding(finding_id="F-MERGE-2", fingerprint="fingerprint-b", check_id="BUG-DATA",
                           subcategory="DATA_INTEGRITY", line_start=3, line_end=6)
    merged = merge_lens_findings([("correctness", [first]), ("reliability", [second])])
    assert len(merged) == 1


# --- the auto-approval policy -----------------------------------------------------------------------------------


def test_a_denied_subcategory_blocks_the_finding() -> None:
    violations = ap.finding_violations(_policy(categories_deny=["INJECTION"]), _policy_finding())
    assert any("INJECTION" in reason and "categories_deny" in reason for reason in violations)


def test_a_denied_check_id_blocks_the_finding() -> None:
    violations = ap.finding_violations(_policy(categories_deny=["SEC-INJECTION"]), _policy_finding())
    assert any("SEC-INJECTION" in reason and "categories_deny" in reason for reason in violations)


def test_an_allowed_subcategory_does_not_admit_the_finding() -> None:
    # The subcategory is the model's own text: a policy cannot be satisfied by it (ADR 0014 §7, fails closed).
    violations = ap.finding_violations(_policy(categories_allow=["INJECTION"]), _policy_finding())
    assert any("categories_allow" in reason for reason in violations)


def test_an_allowed_category_or_check_admits_the_finding() -> None:
    assert ap.finding_violations(_policy(categories_allow=["security"]), _policy_finding()) == []
    assert ap.finding_violations(_policy(categories_allow=["SEC-INJECTION"]), _policy_finding()) == []


def test_unknown_policy_labels_are_reported() -> None:
    warnings = ap.unknown_label_warnings(_policy(categories_allow=["INJECTION", "security"],
                                                 categories_deny=["SEC-INJECTION", "V7"]))
    assert any("'INJECTION'" in w and "admits nothing" in w for w in warnings)
    assert any("'V7'" in w and "only a model's own label" in w for w in warnings)
    assert not any("'security'" in w or "'SEC-INJECTION'" in w for w in warnings)


# --- the CI finding ---------------------------------------------------------------------------------------------


def test_the_ci_finding_carries_the_test_ci_check(tmp_path: Path) -> None:
    info = ci_check.ci_missing(_github_repo(tmp_path))
    assert info is not None
    assert info["check_id"] == "TEST-CI"
    assert info["category"] == "tests"
    assert info["subcategory"] == "CI"
    # The program found it itself, so it is deterministic evidence (ADR 0014 §3).
    assert info["evidence_class"] == "E1"


# --- the run's profile ------------------------------------------------------------------------------------------


def test_dispatch_records_the_standard_profile_and_its_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    install_dispatcher(db_path, monkeypatch,
                       backends={"agy": agy_backend([{"findings": []}]), "vibe": vibe_backend()})

    cli.dispatch("p2")

    with connect(db_path) as conn:
        row = conn.execute("SELECT profile, profile_hash FROM audit_runs WHERE run_id != 'RUN-OLD'").fetchone()
    assert row is not None
    assert row["profile"] == "standard"
    assert len(str(row["profile_hash"])) == 64
    # The run's profile is `standard` with its rubrics and its repository suppression files resolved (ADR 0014 §6
    # and §4): this project has none of either, so the hash is the hash of the same profile with an empty rubric
    # record and an absent suppression record.
    from agi_maestro.repo_suppressions import resolve_run_suppressions
    from agi_maestro.rubrics import resolve_run_rubrics

    expected = resolve_run_rubrics(resolve_profile(), project_key="p2", repo=_repo, approved_hash=None)
    expected = resolve_run_suppressions(expected, project_key="p2", repo=_repo, approved_hash=None)
    assert row["profile_hash"] == expected["profile_hash"]


# --- the verifier's discovered findings -------------------------------------------------------------------------


def test_the_verifier_is_told_the_check_ids_for_new_defects() -> None:
    from agi_maestro.verification import _discovered_section

    section = _discovered_section(["BUG-LOGIC", "SEC-INJECTION"])
    assert "BUG-LOGIC" in section and "SEC-INJECTION" in section
    assert "predates the check catalog" not in section
    legacy = _discovered_section(None)
    assert "SEC-INJECTION" in legacy and "TEST-CI" not in legacy
    assert "predates the check catalog" in legacy
