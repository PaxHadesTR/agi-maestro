"""The evidence class of a finding (ADR 0014 §3 and §7).

The program sets the class, never a model: ``evidence_class_for`` decides it from the check and the source,
``validate_finding_item`` applies it to every candidate, migration 15 backfills it, and it drives three things:
APPLY (an advisory is never applied), the report's sections and the auto-approval policy.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy as ap  # noqa: E402
from agi_maestro.audit_catalog import CatalogError, evidence_class_for, resolve_profile  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    connect,
    initialize,
    save_decisions,
    schema_version,
    validate_finding_item,
)
from agi_maestro.review import ADVISORY_NOTE, generate_review_report  # noqa: E402
from agi_maestro.verification import (  # noqa: E402
    finalize_verified_report,
    submit_verification_results,
)


def _finding_item(**overrides: Any) -> dict[str, Any]:
    """A minimal candidate finding that passes ``validate_finding_item``."""
    item: dict[str, Any] = {
        "finding_id": "F-EV-1",
        "fingerprint": "fp-ev-1",
        "title": "Charge accepts a negative amount",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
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
        "evidence_class": "E2",
        "severity": "MEDIUM",
        "file_path": "src/payment.py",
        "model_independent": 1,
    }
    item.update(overrides)
    return item


def _advisory_candidate() -> dict[str, Any]:
    """A candidate of a check that may only produce an advisory (``TEST-GAP``)."""
    return {
        "finding_id": "F-E4-1",
        "fingerprint": "fp-e4-1",
        "title": "The charge path has no test that would catch a negative amount",
        "check_id": "TEST-GAP",
        "subcategory": "COVERAGE",
        "severity": "MEDIUM",
        "confidence": "LIKELY",
        "file_path": "src/payment.py",
        "symbol": "charge_card",
        "line_start": 4,
        "line_end": 9,
        "evidence": "balance_delta = -amount",
        "impact": "A regression in the negative-amount guard would ship unnoticed.",
        "recommendation": "Add a test that charges a negative amount and asserts the refusal.",
    }


def _confirmed_result(
    candidate_id: str, *, symbol: str, line_start: int, line_end: int, excerpt: str
) -> dict[str, Any]:
    """A verifier verdict that passes the deterministic evidence gate for ``src/payment.py``.

    An E4 candidate (``TEST-GAP``, ids ``F-E4-*``) takes ``PLAUSIBLE`` since step 6, never ``CONFIRMED``; an E2
    candidate takes ``CONFIRMED``.
    """
    return {
        "candidate_finding_id": candidate_id,
        "verdict": "PLAUSIBLE" if candidate_id.startswith("F-E4") else "CONFIRMED",
        "verified_severity": "MEDIUM",
        "verified_confidence": "LIKELY",
        "technical_rationale": "Confirmed against the snapshot.",
        "source_evidence": {
            "file_path": "src/payment.py",
            "line_start": line_start,
            "line_end": line_end,
            "symbol": symbol,
            "evidence_excerpt": excerpt,
        },
        "remediation_review": "Adding a test is safe.",
        "remediation_safe": True,
        "acceptance_criteria": "The new test fails without the guard and passes with it.",
    }


def _publish_and_finalize(
    tmp_path: Path, *, run_id: str, findings: list[dict[str, Any]], results: list[dict[str, Any]]
) -> tuple[Path, Path]:
    """Publish candidates, submit the verifier's verdicts and finalize the run."""
    from agi_maestro.db import ingest_findings
    from test_second_pass_verification import _seed_project_and_run

    db_path, repo_dir, _ = _seed_project_and_run(tmp_path, run_id=run_id)
    stats = ingest_findings(
        db_path,
        project_key="pay",
        run_id=run_id,
        findings=findings,
        report_dir=tmp_path / "reports",
        repo_path=repo_dir,
    )
    vrun_id = stats["verification_run_id"]
    submit_verification_results(
        db_path,
        audit_run_id=run_id,
        verification_run_id=vrun_id,
        verifier_conversation_id=f"conv-verifier-{run_id.lower()}",
        verification_results=results,
    )
    finalize_verified_report(db_path, audit_run_id=run_id, verification_run_id=vrun_id)
    return db_path, repo_dir


@pytest.fixture()
def advisory_run(tmp_path: Path) -> dict[str, Any]:
    """A finalized run whose only finding is a PLAUSIBLE ``TEST-GAP`` advisory."""
    db_path, repo_dir = _publish_and_finalize(
        tmp_path,
        run_id="RUN-E4-1",
        findings=[_advisory_candidate()],
        results=[
            _confirmed_result(
                "F-E4-1", symbol="charge_card", line_start=4, line_end=9, excerpt="balance_delta = -amount"
            )
        ],
    )
    return {"db": db_path, "repo": repo_dir, "run_id": "RUN-E4-1"}


@pytest.fixture()
def reviewed_run(tmp_path: Path) -> dict[str, Any]:
    """A finalized ``standard`` run with one E2 defect and one E4 advisory."""
    defect = _advisory_candidate()
    defect.update(
        {
            "finding_id": "F-E2-1",
            "fingerprint": "fp-e2-1",
            "title": "Negative amount credits the balance",
            "check_id": "BUG-LOGIC",
            "subcategory": "LOGIC",
        }
    )
    db_path, repo_dir = _publish_and_finalize(
        tmp_path,
        run_id="RUN-SECTIONS-1",
        findings=[defect, _advisory_candidate()],
        results=[
            _confirmed_result(
                "F-E2-1", symbol="charge_card", line_start=4, line_end=9, excerpt="balance_delta = -amount"
            ),
            _confirmed_result(
                "F-E4-1", symbol="charge_card", line_start=4, line_end=9, excerpt="balance_delta = -amount"
            ),
        ],
    )
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET profile='standard', profile_hash=? WHERE run_id='RUN-SECTIONS-1'",
            (resolve_profile()["profile_hash"],),
        )
        conn.commit()
    return {"db": db_path, "repo": repo_dir, "run_id": "RUN-SECTIONS-1"}


# --- the rule ---------------------------------------------------------------------------------------------------


def test_an_agent_finding_is_code_evidenced_when_the_check_allows_it() -> None:
    assert evidence_class_for("BUG-LOGIC", "agent") == "E2"


def test_an_agent_finding_is_an_advisory_when_the_check_only_allows_e4() -> None:
    assert evidence_class_for("TEST-GAP", "agent") == "E4"


def test_an_agent_may_not_run_a_check_without_code_or_advisory_evidence() -> None:
    with pytest.raises(CatalogError, match="must not run"):
        evidence_class_for("BUG-STATIC", "agent")


def test_a_program_check_takes_the_first_class_of_its_list() -> None:
    assert evidence_class_for("TEST-CI", "program") == "E1"


def test_a_tool_hit_is_deterministic_evidence() -> None:
    assert evidence_class_for("SEC-SECRETS", "tool") == "E1"


def test_a_legacy_finding_is_code_evidenced() -> None:
    assert evidence_class_for("LEGACY", "agent") == "E2"


def test_an_unknown_source_is_refused() -> None:
    with pytest.raises(CatalogError, match="Unknown finding source"):
        evidence_class_for("BUG-LOGIC", "model")


# --- validate_finding_item --------------------------------------------------------------------------------------


def test_validate_finding_item_sets_the_class_from_the_check() -> None:
    validated = validate_finding_item(
        _finding_item(check_id="BUG-LOGIC"), 0, allowed_check_ids={"BUG-LOGIC", "TEST-GAP"}
    )
    assert validated["evidence_class"] == "E2"
    advisory = validate_finding_item(
        _finding_item(check_id="TEST-GAP"), 0, allowed_check_ids={"BUG-LOGIC", "TEST-GAP"}
    )
    assert advisory["evidence_class"] == "E4"


def test_a_model_sent_evidence_class_is_ignored() -> None:
    validated = validate_finding_item(
        _finding_item(check_id="BUG-LOGIC", evidence_class="E1"), 0, allowed_check_ids={"BUG-LOGIC"}
    )
    assert validated["evidence_class"] == "E2"
    advisory = validate_finding_item(
        _finding_item(check_id="TEST-GAP", evidence_class="E1"), 0, allowed_check_ids={"TEST-GAP"}
    )
    assert advisory["evidence_class"] == "E4"


def test_a_legacy_run_still_gets_the_class_of_the_check_it_names() -> None:
    validated = validate_finding_item(_finding_item(check_id="TEST-GAP"), 0, allowed_check_ids=None)
    assert validated["check_id"] == "TEST-GAP"
    assert validated["evidence_class"] == "E4"
    legacy = validate_finding_item(_finding_item(category="V7"), 0, allowed_check_ids=None)
    assert legacy["check_id"] == "LEGACY"
    assert legacy["evidence_class"] == "E2"


# --- migration 15 -----------------------------------------------------------------------------------------------


def test_migration_15_backfills_the_evidence_class(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    # A schema-14 database: the column migration 15 adds is dropped again and the version is rewound, so the
    # upgrade has to add it and backfill it from the catalog.
    with connect(db_path) as conn:
        for table in ("findings", "candidate_findings"):
            conn.execute(f"ALTER TABLE {table} DROP COLUMN evidence_class")
        conn.execute("PRAGMA user_version = 14")
        conn.commit()
    assert schema_version(db_path) == 14
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p2', 'P2', '/repo/p2', 'ag-p2')"
        )
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-14', 'p2', 'COMPLETED')")
        for finding_id, check_id in (
            ("CI-MISSING-001", "TEST-CI"),
            ("F-GAP", "TEST-GAP"),
            ("F-LOGIC", "BUG-LOGIC"),
            ("F-LEGACY", "LEGACY"),
        ):
            conn.execute(
                "INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, check_id, "
                "severity, confidence, evidence, impact, recommendation, execution_eligible) "
                "VALUES(?, 'p2', 'RUN-14', ?, 'A finding', 'V7', ?, 'HIGH', 'CONFIRMED', 'evidence', 'impact', "
                "'recommendation', 1)",
                (finding_id, f"fp-{finding_id}", check_id),
            )
        # A second project's CI finding: a suffixed id and a LEGACY check, but the CI fingerprint.
        conn.execute(
            "INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, check_id, "
            "severity, confidence, evidence, impact, recommendation) "
            "VALUES('CI-MISSING-001-p2', 'p2', 'RUN-14', 'ci-missing-github-actions', 'A finding', 'CI', 'LEGACY', "
            "'MEDIUM', 'CONFIRMED', 'evidence', 'impact', 'recommendation')"
        )
        conn.execute(
            "INSERT INTO candidate_findings(candidate_id, candidate_finding_id, run_id, project_key, snapshot_id, "
            "base_commit_sha, fingerprint, title, category, check_id, severity, confidence, evidence, impact, "
            "recommendation) VALUES('C-GAP', 'F-GAP', 'RUN-14', 'p2', 'snap-14', 'abc', 'fp-c-gap', 'A finding', "
            "'V7', 'TEST-GAP', 'HIGH', 'CONFIRMED', 'evidence', 'impact', 'recommendation')"
        )
        conn.commit()

    out = initialize(db_path, backup=False)
    # Migration 15 backfills the class; migration 16 (the resolved profile) runs after it on the same upgrade.
    # Every later migration runs on the same upgrade.
    from agi_maestro.db import SCHEMA_VERSION

    assert [migration["version"] for migration in out["applied"]] == list(range(15, SCHEMA_VERSION + 1))

    with connect(db_path) as conn:
        for table in ("findings", "candidate_findings"):
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            assert "evidence_class" in columns
        classes = {
            row["finding_id"]: row["evidence_class"]
            for row in conn.execute("SELECT finding_id, evidence_class FROM findings")
        }
        assert classes["CI-MISSING-001"] == "E1"
        assert classes["F-GAP"] == "E4"
        assert classes["F-LOGIC"] == "E2"
        assert classes["F-LEGACY"] == "E2"
        candidate = conn.execute(
            "SELECT evidence_class FROM candidate_findings WHERE candidate_id='C-GAP'"
        ).fetchone()
        assert candidate["evidence_class"] == "E4"


# --- APPLY and execution ----------------------------------------------------------------------------------------


def test_finalization_never_makes_an_advisory_execution_eligible(advisory_run: dict[str, Any]) -> None:
    with connect(advisory_run["db"]) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id='F-E4-1'").fetchone()
    assert row is not None
    assert row["evidence_class"] == "E4"
    assert row["verification_status"] == "VERIFIED"
    assert int(row["execution_eligible"]) == 0


def test_apply_on_an_advisory_is_refused_and_defer_works(advisory_run: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match=r"advisories \(E4\) cannot be applied"):
        save_decisions(
            advisory_run["db"],
            project_key="pay",
            run_id="RUN-E4-1",
            decisions=[{"finding_id": "F-E4-1", "decision": "APPLY"}],
        )
    saved = save_decisions(
        advisory_run["db"],
        project_key="pay",
        run_id="RUN-E4-1",
        decisions=[{"finding_id": "F-E4-1", "decision": "DEFER"}],
    )
    assert saved["counts"]["DEFER"] == 1
    with connect(advisory_run["db"]) as conn:
        row = conn.execute("SELECT lifecycle FROM findings WHERE finding_id='F-E4-1'").fetchone()
    assert row["lifecycle"] == "DEFERRED"


# --- the report -------------------------------------------------------------------------------------------------


def test_the_report_has_defects_advisories_and_scope_in_that_order(reviewed_run: dict[str, Any]) -> None:
    text = generate_review_report(reviewed_run["db"], project_key="pay", run_id="RUN-SECTIONS-1")
    defects_at = text.index("## 2. Defects (E1-E3)")
    advisories_at = text.index("## 3. Advisories (E4)")
    scope_at = text.index("## 4. Scope")
    assert defects_at < advisories_at < scope_at

    defects = text[defects_at:advisories_at]
    advisories = text[advisories_at:scope_at]
    assert "F-E2-1" in defects
    assert "F-E4-1" not in defects
    assert "F-E4-1" in advisories
    assert "F-E2-1" not in advisories
    # Each finding line shows its evidence class next to the check.
    assert "**Check:** `BUG-LOGIC` | **Evidence Class:** `E2`" in defects
    assert ADVISORY_NOTE in advisories


def test_the_scope_section_names_the_profile_and_its_hash(reviewed_run: dict[str, Any]) -> None:
    text = generate_review_report(reviewed_run["db"], project_key="pay", run_id="RUN-SECTIONS-1")
    scope = text[text.index("## 4. Scope"):]
    assert "`standard`" in scope
    assert resolve_profile()["profile_hash"] in scope
    assert "`security`" in scope and "`SEC-INJECTION`" in scope
    assert "`TEST-CI`" in scope
    assert "`full`" in scope


def test_the_scope_section_reads_a_run_recorded_before_profiles() -> None:
    from agi_maestro.review import _scope_section

    lines = _scope_section({"profile": None, "profile_hash": None})
    text = "\n".join(lines)
    assert "standard (recorded before profiles)" in text
    assert "`full`" in text


def test_the_scope_section_reports_a_catalog_that_cannot_be_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import audit_catalog
    from agi_maestro.review import _scope_section

    def broken(_name: str = audit_catalog.DEFAULT_PROFILE) -> dict[str, Any]:
        raise CatalogError("the catalog file is missing")

    monkeypatch.setattr(audit_catalog, "resolve_profile", broken)
    text = "\n".join(_scope_section({"profile": "standard", "profile_hash": "abc"}))
    assert "## 4. Scope" in text
    assert "the catalog file is missing" in text


# --- the auto-approval policy -----------------------------------------------------------------------------------


def test_an_e4_evidence_class_is_rejected_by_the_policy() -> None:
    with pytest.raises(ValueError, match="E4 is never eligible"):
        ap.validate_policy({**ap.DEFAULT_POLICY, "evidence_classes": ["E4"]})


def test_the_default_policy_admits_an_e3_finding() -> None:
    assert ap.finding_violations(_policy(), _policy_finding(evidence_class="E3")) == []


def test_an_e4_finding_is_always_blocked() -> None:
    violations = ap.finding_violations(_policy(), _policy_finding(evidence_class="E4"))
    assert any("E4" in reason for reason in violations)
    # Even a policy written by hand that lists E4 cannot admit it.
    hand_written = {**ap.DEFAULT_POLICY, "allow_single_model_verification": True,
                    "evidence_classes": ["E1", "E2", "E3", "E4"]}
    assert any("E4" in reason for reason in ap.finding_violations(hand_written, _policy_finding(evidence_class="E4")))


def test_a_denied_check_blocks_the_finding() -> None:
    violations = ap.finding_violations(_policy(checks_deny=["SEC-INJECTION"]), _policy_finding())
    assert any("SEC-INJECTION" in reason and "checks_deny" in reason for reason in violations)


def test_checks_allow_blocks_a_finding_of_another_check() -> None:
    violations = ap.finding_violations(_policy(checks_allow=["BUG-LOGIC"]), _policy_finding())
    assert any("SEC-INJECTION" in reason and "checks_allow" in reason for reason in violations)
    assert ap.finding_violations(_policy(checks_allow=["SEC-INJECTION"]), _policy_finding()) == []


def test_an_unknown_check_id_in_the_policy_is_reported() -> None:
    warnings = ap.unknown_label_warnings(_policy(checks_allow=["SEC-NOPE"], checks_deny=["BUG-LOGIC"]))
    assert any("'SEC-NOPE'" in warning and "checks_allow" in warning for warning in warnings)
    assert not any("'BUG-LOGIC'" in warning for warning in warnings)


def test_the_apply_candidates_query_carries_the_evidence_class(advisory_run: dict[str, Any]) -> None:
    with connect(advisory_run["db"]) as conn:
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, superseded) "
            "VALUES('F-E4-1', 'RUN-E4-1', 'APPLY', 0)"
        )
        conn.commit()
        candidates = ap.apply_candidates(conn, "pay", "RUN-E4-1")
    assert [candidate["evidence_class"] for candidate in candidates] == ["E4"]


def test_migration_15_marks_a_suffixed_ci_finding_e1_and_an_advisory_not_executable(tmp_path: Path) -> None:
    """Review findings: the CI fingerprint identifies a suffixed CI finding, and an E4 row loses execution_eligible."""
    test_migration_15_backfills_the_evidence_class(tmp_path)
    db_path = tmp_path / "database" / "agi-maestro.db"
    with connect(db_path) as conn:
        ci = conn.execute("SELECT evidence_class FROM findings WHERE finding_id='CI-MISSING-001-p2'").fetchone()
        gap = conn.execute("SELECT evidence_class, execution_eligible FROM findings WHERE finding_id='F-GAP'").fetchone()
        logic = conn.execute("SELECT execution_eligible FROM findings WHERE finding_id='F-LOGIC'").fetchone()
    assert ci["evidence_class"] == "E1"
    assert (gap["evidence_class"], int(gap["execution_eligible"])) == ("E4", 0)
    assert int(logic["execution_eligible"]) == 1
