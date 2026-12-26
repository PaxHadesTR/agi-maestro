"""The confirmed defects of the release audit, each with the test that fails without its fix.

The audit, verification and fix pipeline, one section per item:

1. **A verifier discovery that reuses a primary candidate id.** The insert was ``INSERT OR IGNORE``, so a new defect
   whose ``finding_id`` a primary candidate already used was dropped and only listed as a duplicate, even though its
   fingerprint was new. Only the fingerprint decides now; a taken id gets a free suffix.
2. **A capped advisory kept the run PENDING.** ``get_verification_status`` counted candidates without a canonical
   finding, and the noise cap deliberately leaves capped advisories without one: after a follow-up the run never read
   as resolved. An advisory verdict is a decision, capped or not.
3. **A rejection overwrote the user's decision.** The REJECTED/NOT_PLAUSIBLE branch of the finalization rewrote any
   existing finding's lifecycle, DISMISSED and RESOLVED included, and a later confirmation reopens REJECTED, so the
   decision was lost. Only a finding still in play (OPEN, STALE, SKIPPED, REJECTED) is rewritten.
4. **A partial run was used as the next diff base.** A multi-pass run with a failed pass ends READY_FOR_REVIEW with
   PARTIAL coverage, and ``audit_scope.last_finished_run`` took it as the base of the next diff audit.
5. **BUG-STATIC promised rules the pinned ruff rules do not have** (unreachable code, call arity). The check's focus
   and the ADR row now say what ``ruff-rules.txt`` reports.
6. **The advisory note sent every reader to a terminal** while the run's page in the app has its own export dialog.
7. **A lapsed authorization was printed as AUTHORIZED.** The status is turned into EXPIRED lazily, by the executor and
   the CLI, so a regenerated report showed an authorization the next execution refuses.
8. **The advisory-cap line printed today's cap beside an old count.**
9. **The E3 lines contradicted each other**: every report printed the repro-first line and a profile without E3 added
   a second E3 line saying it is not in the profile.
10. **NEEDS_ESCALATION explained only half of what to do**: the first run consumed the approval, so ``--escalate`` is
    refused until a new one is recorded, and ``--background`` is rejected outright.
11. **A repository of ``*_test.py`` files got the compileall smoke check**, and ``unittest discover`` would have
    collected nothing from it.
12. **A crash in the delivery stage could not be resumed** past the 24-hour window: ``approve --exec`` refuses a
    COMPLETED execution, and the delivery was stuck for good.
13. **A Python manifest with no tests hid a Node test script**, so the JS tests were never run.
14. **The Windows Java wrapper was ignored**, so a project shipping ``gradlew.bat``/``mvnw.cmd`` reported
    ``not-detected`` although its wrapper works.
15. **A test run had no ``CI``**, so ``vitest`` and ``react-scripts test`` watched and the run timed out.
16. **The first prompt of a second candidate said "attempt 0"** while carrying an earlier model's failure.
17. **An untracked new file was never scanned** by the red-team secret, destructive and print checks: ``git diff HEAD``
    does not show it.
18. **An unchanged repository spent an advisor turn** on the old run, every scheduled audit.

Every test uses a throw-away database and repository under ``tmp_path``; no agent CLI, Engine, Docker or network runs.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import audit_scope, auto_delivery, ci_check, executor, repair  # noqa: E402
from agi_maestro import verification as v  # noqa: E402
from agi_maestro.audit_catalog import check_by_id  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import advisor_report, jobs  # noqa: E402
from agi_maestro.engine import execution as execution_kind  # noqa: E402
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from agi_maestro.review import (  # noqa: E402
    ADVISORY_NOTE,
    _advisory_cap_lines,
    _scope_section,
    generate_review_report,
)
from dispatch_fakes import DEFAULT_V2_TABLE, _models_from_table, add_routing_table, add_snapshot  # noqa: E402
from test_audit_scope import (  # noqa: E402
    _commit as _scope_commit,
    _db as _scope_db,
    _git as _scope_git,
    _repo as _scope_repo,
    _run as _scope_run,
)
from test_diff_policy import (  # noqa: E402
    FINDING as RED_TEAM_FINDING,
    _check as _red_team_check,
    _snapshot as _red_team_snapshot,
    _worktree as _red_team_worktree,
)
from test_engine_execution import _run_handler as _engine_run_handler  # noqa: E402
from test_executor_and_recovery import _sanitized_execution_worktree, _seed_execution_rows  # noqa: E402
from test_repair_loop import (  # noqa: E402
    FakeTests as RepairFakeTests,
    FakeWriter as RepairFakeWriter,
    _finding as _repair_finding,
    _fix_calculator_with_print,
    _passed as _repair_passed,
    _prepare as _repair_prepare,
    _run as _repair_run,
)
from test_simple_approval_ci_and_tests import (  # noqa: E402
    _manifest_repo,
    _these_tools_are_installed,
)
from test_verification_stuck_states import F1, F2, RUN, _one, _seed, _verdict  # noqa: E402
from test_weekly_advisor_report import _config as _advisor_config  # noqa: E402


def _rows(db_path: Path, sql: str, *args: Any) -> list[sqlite3.Row]:
    """Every row of one query, with the columns by name."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def _vrun(db_path: Path) -> str:
    return str(_one(db_path, "SELECT verification_run_id FROM audit_verification_runs")[0])


# --- verify-2: a discovery that reuses a primary id is its own candidate ------------------------------------------


def test_a_discovery_that_reuses_a_primary_id_with_a_new_fingerprint_is_stored_and_queued(tmp_path: Path) -> None:
    """The id does not say "same defect"; the fingerprint does (ADR 0016 §0)."""
    db_path = _seed(tmp_path)
    # The same id as the primary candidate F-ST-1, and the content of F2: the fingerprint is a new one.
    discovery = {**F2, "finding_id": "F-ST-1"}
    vrun = _vrun(db_path)

    out = v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=vrun,
        verifier_conversation_id="11111111-2222-4333-8444-555555555555",
        verification_results=[_verdict("F-ST-1")],
        verifier_discovered_findings=[discovery],
    )

    assert out["duplicate_discoveries"] == []
    stored = _rows(
        db_path,
        "SELECT candidate_finding_id, fingerprint, source_origin FROM candidate_findings "
        "WHERE run_id=? AND source_origin='VERIFIER_DISCOVERED'",
        RUN,
    )
    assert len(stored) == 1
    assert stored[0]["candidate_finding_id"] != "F-ST-1"
    assert stored[0]["candidate_finding_id"].startswith("F-ST-1")
    primary = _one(db_path, "SELECT fingerprint FROM candidate_findings WHERE candidate_finding_id='F-ST-1'")
    assert stored[0]["fingerprint"] != primary[0]

    # The follow-up round the run owes is the one that decides the discovery.
    finalized = v.finalize_verified_report(db_path, audit_run_id=RUN, verification_run_id=vrun)
    assert finalized["pending_discovered_candidate_ids"] == [stored[0]["candidate_finding_id"]]
    assert finalized["followup_verification_run_id"] == f"VRUN-{RUN}-DISC"
    queued = _one(
        db_path, "SELECT status FROM verification_dispatch_queue WHERE verification_run_id=?",
        f"VRUN-{RUN}-DISC",
    )
    assert queued is not None and queued[0] == "QUEUED"


def test_a_discovery_of_a_defect_the_run_already_holds_is_still_a_duplicate(tmp_path: Path) -> None:
    """The fingerprint still decides a real duplicate, whatever id the verifier cites."""
    db_path = _seed(tmp_path)

    out = v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=_vrun(db_path),
        verifier_conversation_id="11111111-2222-4333-8444-555555555555",
        verification_results=[_verdict("F-ST-1")],
        verifier_discovered_findings=[dict(F1)],
    )

    assert out["duplicate_discoveries"] == ["F-ST-1"]


# --- verify-3: a capped advisory is a decision, not an unresolved candidate ---------------------------------------


def _advisory_cap_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cap: int) -> None:
    """``[audit] max_advisories`` in the run's own configuration file."""
    config = tmp_path / "config.toml"
    config.write_text(f"[audit]\nmax_advisories = {cap}\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))


def test_a_capped_advisory_is_resolved_once_its_follow_up_is_finalized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap leaves advisories without a canonical finding; that is not work the follow-up still owes."""
    _advisory_cap_config(tmp_path, monkeypatch, 1)
    # `SEC-AUTHZ` may produce an advisory, so an E2 candidate of that check takes an ADVISORY verdict (ADR 0014 §3).
    advisory_one = {**F1, "check_id": "SEC-AUTHZ"}
    advisory_two = {**F2, "check_id": "SEC-AUTHZ"}
    db_path = _seed(tmp_path, [advisory_one, advisory_two])
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, _models_from_table(DEFAULT_V2_TABLE))
    discovery = {**F1, "finding_id": "F-ST-D", "fingerprint": "fp-st-d", "title": "Missing upper bound",
                 "line_start": 4, "line_end": 4, "evidence": "    return True"}
    vrun = _vrun(db_path)
    evidence = {"file_path": "src/payment.py", "line_start": 1, "line_end": 1, "symbol": "charge",
                "excerpt": "def charge(amount: int):"}

    # Two advisories over a cap of one: one is kept, one is only counted, and the discovery owes a follow-up.
    out = v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=vrun,
        verifier_conversation_id="11111111-2222-4333-8444-555555555555",
        verification_results=[_verdict("F-ST-1", "ADVISORY", source_evidence=evidence),
                              _verdict("F-ST-2", "ADVISORY", source_evidence=evidence)],
        verifier_discovered_findings=[discovery],
    )
    assert out["duplicate_discoveries"] == []
    finalized = v.finalize_verified_report(db_path, audit_run_id=RUN, verification_run_id=vrun)
    assert finalized["stats"]["advisories_capped"] == 1
    follow_up = str(finalized["followup_verification_run_id"])
    assert follow_up.endswith("-DISC")

    # The follow-up decides the discovery, and the run is over.
    v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=follow_up,
        verifier_conversation_id="22222222-3333-4444-8555-666666666666",
        verification_results=[_verdict("F-ST-D", source_evidence={
            "file_path": "src/payment.py", "line_start": 4, "line_end": 4, "symbol": "charge",
            "excerpt": "    return True",
        })],
    )
    v.finalize_verified_report(db_path, audit_run_id=RUN, verification_run_id=follow_up)

    status = v.get_verification_status(db_path, audit_run_id=RUN)
    assert status["verification_run_id"] == follow_up  # the newest run is still the one shown
    assert status["unresolved_count"] == 0
    assert status["evidence_validation_status"] != "PENDING"


# --- verify-4: a rejection never overwrites the user's decision ---------------------------------------------------


def _seed_finding(db_path: Path, *, lifecycle: str) -> None:
    """One canonical finding of the run, with the lifecycle the user (or a rule) left it in.

    Its fingerprint is the candidate's own, which is what the finalization looks a finding up by.
    """
    fingerprint = str(_one(
        db_path, "SELECT fingerprint FROM candidate_findings WHERE candidate_finding_id='F-ST-1'"
    )[0])
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, severity, confidence,
                   file_path, symbol, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible
               ) VALUES('F-KEPT-1', 'p2', ?, ?, 'Charge accepts negative amounts', 'DATA_INTEGRITY', 'BUG-LOGIC',
                        'HIGH', 'LIKELY', 'src/payment.py', 'charge', 1, 4, 'def charge(amount: int):',
                        'Refunds can be triggered.', 'Reject amount <= 0 early.', ?, 'VERIFIED', 0)""",
            (RUN, fingerprint, lifecycle),
        )
        conn.commit()


@pytest.mark.parametrize("lifecycle", ["DISMISSED", "RESOLVED", "DEFERRED", "SUPPRESSED", "ARCHIVED"])
def test_a_rejected_reproposal_keeps_a_closed_finding_closed(tmp_path: Path, lifecycle: str) -> None:
    """A rejection is news only for a finding still in play: the user's decision stands (ADR 0016 §5)."""
    db_path = _seed(tmp_path)
    _seed_finding(db_path, lifecycle=lifecycle)
    vrun = _vrun(db_path)

    v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=vrun,
        verifier_conversation_id="11111111-2222-4333-8444-555555555555",
        verification_results=[_verdict("F-ST-1", "REJECTED")],
    )
    v.finalize_verified_report(db_path, audit_run_id=RUN, verification_run_id=vrun)

    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-KEPT-1'")[0] == lifecycle
    assert _one(db_path, "SELECT status FROM candidate_findings WHERE candidate_finding_id='F-ST-1'")[0] == "REJECTED"
    history = _one(
        db_path, "SELECT reason FROM finding_history WHERE finding_id='F-KEPT-1' AND to_lifecycle='REJECTED'"
    )
    assert history is None  # nothing was recorded as changing


def test_a_rejected_reproposal_still_closes_a_finding_that_is_still_open(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _seed_finding(db_path, lifecycle="OPEN")
    vrun = _vrun(db_path)

    v.submit_verification_results(
        db_path,
        audit_run_id=RUN,
        verification_run_id=vrun,
        verifier_conversation_id="11111111-2222-4333-8444-555555555555",
        verification_results=[_verdict("F-ST-1", "REJECTED")],
    )
    v.finalize_verified_report(db_path, audit_run_id=RUN, verification_run_id=vrun)

    assert _one(db_path, "SELECT lifecycle FROM findings WHERE finding_id='F-KEPT-1'")[0] == "REJECTED"
    assert _one(
        db_path, "SELECT reason FROM finding_history WHERE finding_id='F-KEPT-1' AND to_lifecycle='REJECTED'"
    )[0] == "REJECTED_BY_SECOND_PASS_VERIFIER"


# --- findings-1: only a fully covered run is the next diff base ---------------------------------------------------


@pytest.mark.parametrize("event_type", ["PRIMARY_PASS_FAILED", "PRIMARY_PASS_TIMEOUT"])
def test_a_run_with_a_pass_that_did_not_finish_is_not_the_next_diff_base(
    tmp_path: Path, event_type: str
) -> None:
    """A partial run's report says PARTIAL; its base commit is not a complete baseline (ADR 0015 §3)."""
    repo = _scope_repo(tmp_path)
    complete_base = _scope_git(repo, "rev-parse", "HEAD")
    db = _scope_db(tmp_path, repo)
    _scope_run(db, "RUN-COMPLETE", "COMPLETED", complete_base)
    partial_base = _scope_commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "later")
    _scope_run(db, "RUN-PARTIAL", "READY_FOR_REVIEW", partial_base)
    details = (
        {"failed_passes": [{"pass": "security", "checks": [], "reason": "the answer was not valid JSON"}]}
        if event_type == "PRIMARY_PASS_FAILED"
        else {"passes": ["security"]}
    )
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES('p', 'RUN-PARTIAL', ?, ?)",
            (event_type, json.dumps(details)),
        )
        conn.commit()

    with connect(db) as conn:
        scope = audit_scope.compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "diff"
    assert scope["base"] == complete_base


def test_a_run_whose_failed_pass_finished_in_a_later_attempt_is_complete(tmp_path: Path) -> None:
    """Only the last word counts: the pass row says the run's coverage is whole."""
    repo = _scope_repo(tmp_path)
    base = _scope_git(repo, "rev-parse", "HEAD")
    db = _scope_db(tmp_path, repo)
    _scope_run(db, "RUN-RESUMED", "READY_FOR_REVIEW", base)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES('p', 'RUN-RESUMED', ?, ?)",
            ("PRIMARY_PASS_FAILED", json.dumps({"errors": ["security: the answer was not valid JSON"]})),
        )
        conn.execute(
            "INSERT INTO audit_primary_passes(run_id, pass_name, status) VALUES('RUN-RESUMED', 'security', 'FINISHED')"
        )
        conn.commit()
    _scope_commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "later")

    with connect(db) as conn:
        scope = audit_scope.compute_diff_scope(conn, "p", repo)

    assert scope["base"] == base


def test_only_a_partial_run_gives_the_full_scope_fallback(tmp_path: Path) -> None:
    repo = _scope_repo(tmp_path)
    db = _scope_db(tmp_path, repo)
    _scope_run(db, "RUN-PARTIAL", "READY_FOR_REVIEW", _scope_git(repo, "rev-parse", "HEAD"))
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES('p', 'RUN-PARTIAL', ?, ?)",
            ("PRIMARY_PASS_FAILED", json.dumps({"failed_passes": [{"pass": "security", "checks": []}]})),
        )
        conn.commit()

    with connect(db) as conn:
        scope = audit_scope.compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert "no earlier audit to diff against" in scope["reason"]


# --- findings-2: BUG-STATIC says what the pinned rules report -----------------------------------------------------


def test_the_bug_static_focus_names_no_rule_the_pinned_rules_do_not_have() -> None:
    """``ruff-rules.txt`` has neither an unreachable-code rule nor call-arity analysis (ADR 0014 §2)."""
    focus = str(check_by_id("BUG-STATIC")["focus"]).lower()

    assert "unreachable" not in focus
    assert "arity" not in focus
    assert "undefined names" in focus
    assert "format-string" in focus


def test_the_bug_static_row_of_the_adr_says_the_same() -> None:
    adr = (Path(__file__).resolve().parent.parent / "docs" / "adr" / "0014-audit-checks-evidence-and-profiles.md")
    row = next(line for line in adr.read_text(encoding="utf-8").splitlines()
               if line.startswith("| bugs | `BUG-STATIC`"))

    assert "unreachable" not in row
    assert "arity" not in row


# --- findings-3 and findings-4: the report's own two lines -------------------------------------------------------


def _report_db(tmp_path: Path, *, expires_at: str | None = None) -> Path:
    """A project with one finalized run, and optionally an AUTHORIZED approval (which may have lapsed)."""
    db_path = tmp_path / "database" / "auditor.db"
    (tmp_path / "repo").mkdir(parents=True)
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(tmp_path / "repo"),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('RUN-1', 'p', 'READY_FOR_REVIEW', 'abc', 'tree')"
        )
        if expires_at is not None:
            conn.execute(
                """INSERT INTO execution_approvals(
                       approval_id, project_key, run_id, approval_token, approved_finding_ids, base_commit,
                       working_tree_hash, status, authorized_by, expires_at
                   ) VALUES('APPR-1', 'p', 'RUN-1', 'agya_t', '[]', 'abc', 'tree', 'AUTHORIZED', 'user', ?)""",
                (expires_at,),
            )
        conn.commit()
    return db_path


def test_the_advisories_section_names_the_app_and_the_terminal_command(tmp_path: Path) -> None:
    """Every reader was sent to a terminal while the run's page has its own export dialog (ADR 0018 §3)."""
    report = generate_review_report(_report_db(tmp_path), project_key="p", run_id="RUN-1")

    section = report.split("## 3. Advisories (E4)", 1)[1]
    assert "run's page in the app" in section
    assert "agimaestro advisories export --project <key> --ids <id,id,...>" in section
    assert "it never happens automatically" in section


def test_a_lapsed_authorization_is_shown_as_expired(tmp_path: Path) -> None:
    """The row stays AUTHORIZED until the executor looks at it; the report must not promise it (ADR 0015 §3)."""
    lapsed = (jobs.utcnow() - timedelta(hours=2)).isoformat()
    report = generate_review_report(_report_db(tmp_path, expires_at=lapsed), project_key="p", run_id="RUN-1")

    assert "**Execution Authorization Status:** `EXPIRED (APPR-1)" in report
    assert "AUTHORIZED" not in report.split("**Execution Authorization Status:**", 1)[1].splitlines()[0]


def test_a_live_authorization_is_shown_with_the_time_it_holds_until(tmp_path: Path) -> None:
    later = (jobs.utcnow() + timedelta(hours=2)).isoformat()
    db_path = _report_db(tmp_path, expires_at=later)

    report = generate_review_report(db_path, project_key="p", run_id="RUN-1")

    assert "**Execution Authorization Status:** `AUTHORIZED (APPR-1) valid until " in report
    # The renderer never writes the row.
    assert _one(db_path, "SELECT status FROM execution_approvals WHERE approval_id='APPR-1'")[0] == "AUTHORIZED"


# --- findings-5: the cap line does not read today's setting -------------------------------------------------------


def test_the_advisory_cap_line_does_not_change_with_the_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The setting is not the cap the run was audited with: an old report could state an impossible cap."""
    run = {"run_id": "RUN-1", "advisories_capped": 3}
    lines: list[list[str]] = []
    for cap in (3, 25):
        config = tmp_path / f"config-{cap}.toml"
        config.write_text(f"[audit]\nmax_advisories = {cap}\n", encoding="utf-8")
        monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
        lines.append(_advisory_cap_lines(dict(run)))

    assert lines[0] == lines[1] == [
        "- **Advisories Over the Cap:** 3 advisories over the run's advisory cap were not kept"
    ]
    assert "cap of" not in lines[0][0]


# --- findings-6: the two E3 lines are exclusive -------------------------------------------------------------------


@pytest.mark.parametrize(
    "profile, expected, unexpected",
    [
        ("standard", "not in this profile; use pre-release or security-deep for repro-first fixes", "repro test first"),
        ("pre-release", "repro test first: red twice before the fix, green twice after", "not in this profile"),
    ],
)
def test_a_report_shows_exactly_one_e3_line(profile: str, expected: str, unexpected: str) -> None:
    text = "\n".join(_scope_section({"profile": profile, "profile_hash": "abc"}))

    e3_lines = [line for line in text.splitlines() if "E3 (reproducible evidence)" in line]
    assert len(e3_lines) == 1, e3_lines
    assert expected in e3_lines[0]
    assert unexpected not in e3_lines[0]


# --- fix-1: the escalation reason names both commands -------------------------------------------------------------


def test_the_needs_escalation_reason_names_approve_and_escalate(tmp_path: Path) -> None:
    """The first run consumed the approval, so ``--escalate`` fails until `approve` records a new one."""
    db_path, token, _repo, _base = _repair_prepare(
        tmp_path, [_repair_finding("F-CALC-1", "calculator.py")], escalation=True
    )
    writer = RepairFakeWriter([{"edit": _fix_calculator_with_print} for _ in range(4)])

    result = _repair_run(
        tmp_path, db_path, token, writer=writer, tests=RepairFakeTests([_repair_passed()] * 5)
    )

    assert result["findings"][0]["status"] == "NEEDS_ESCALATION"
    reason = str(result["findings"][0]["error"])
    assert "agimaestro approve --project calc" in reason
    assert "agimaestro execute-approved --project calc --escalate" in reason
    assert reason.index("approve --project") < reason.index("execute-approved")


# --- fix-7: the first prompt of another model's attempt ------------------------------------------------------------


@pytest.mark.parametrize("builder", ["repair", "repro"])
def test_the_first_prompt_of_a_second_candidate_carries_the_earlier_failure(
    tmp_path: Path, builder: str
) -> None:
    """The feedback is the earlier model's failure, not this model's attempt 0 (ADR 0012 §1.2)."""
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / "calculator.py").write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")
    finding = _repair_finding("F-CALC-1", "calculator.py")
    failure = "FAILED tests/test_calculator.py - AssertionError: ZeroDivisionError"

    if builder == "repair":
        prompt = repair.build_repair_prompt(
            finding, worktree=worktree, allowed=["calculator.py"], manifest=["calculator.py"],
            feedback=failure, attempt=1, max_attempts=2,
        )
    else:
        prompt = repair.build_repro_prompt(
            finding, worktree=worktree, path="tests/test_agimaestro_repro_calc.py", manifest=["calculator.py"],
            feedback=failure, attempt=1, max_attempts=2,
        )

    assert "AN EARLIER ATTEMPT BY ANOTHER MODEL FAILED. Avoid this:" in prompt
    assert failure in prompt
    assert "attempt 0" not in prompt


def test_a_second_attempt_on_the_same_model_keeps_the_attempt_count(tmp_path: Path) -> None:
    worktree = tmp_path / "wt"
    worktree.mkdir()
    finding = _repair_finding("F-CALC-1", "calculator.py")

    prompt = repair.build_repair_prompt(
        finding, worktree=worktree, allowed=["calculator.py"], manifest=[], feedback="boom",
        attempt=2, max_attempts=2,
    )

    assert "PREVIOUS ATTEMPT FAILED (attempt 1 of at most 2 for this model)." in prompt
    assert "AN EARLIER ATTEMPT BY ANOTHER MODEL" not in prompt


# --- fix-8: an untracked new file is scanned too ------------------------------------------------------------------


def test_an_untracked_new_test_file_with_a_token_fails_the_red_team_check(tmp_path: Path) -> None:
    """``git diff HEAD`` never shows an untracked file, so its whole content is checked as added lines."""
    repo = _red_team_worktree(tmp_path)
    before = _red_team_snapshot(repo)
    (repo / "tests" / "auth_test.py").write_text(
        'TOKEN = "ghp_' + "a" * 30 + '"\n\n\ndef test_nothing():\n    assert TOKEN\n', encoding="utf-8"
    )

    result = _red_team_check(repo, before)

    assert result["passed"] is False
    assert "secret" in result["notes"]
    assert result["changed_files"] == ["tests/auth_test.py"]


def test_an_untracked_new_module_with_a_raw_print_fails_the_red_team_check(tmp_path: Path) -> None:
    repo = _red_team_worktree(tmp_path)
    before = _red_team_snapshot(repo)
    (repo / "helper.py").write_text("def helper():\n    print('debug')\n    return 1\n", encoding="utf-8")

    result = _red_team_check(repo, before, allowed_files={"helper.py"})

    assert result["passed"] is False
    assert "raw print()" in result["notes"]


def test_a_tracked_file_is_checked_by_the_diff_alone(tmp_path: Path) -> None:
    """The content of a file the diff already shows is not scanned a second time as a whole new file."""
    repo = _red_team_worktree(tmp_path)
    before = _red_team_snapshot(repo)
    (repo / "calculator.py").write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n\n\ndef divide(a, b):\n    return a / b\n",
        encoding="utf-8",
    )

    result = _red_team_check(repo, before)

    assert result["passed"] is True, result


# --- fix-3: a delivery-pending execution resumes past the 24-hour window ------------------------------------------


def test_a_delivery_pending_execution_resumes_after_the_window_and_queues_its_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the approved delivery stage is left, and ``approve --exec`` refuses a COMPLETED execution."""
    from agi_maestro.engine import kinds, runner

    monkeypatch.setattr(runner, "ensure_engine", lambda *args, **kwargs: None)  # no test starts an Engine
    repo, worktree, base, commit = _sanitized_execution_worktree(tmp_path)
    db_path = tmp_path / "database" / "auditor.db"
    _seed_execution_rows(
        db_path, repo=repo, worktree=worktree, base=base, commit=commit, status="COMPLETED",
        review_branch="audit-fix/run-fix-abcdef01", resolved=True,
    )
    with connect(db_path) as conn:
        conn.execute("UPDATE projects SET delivery_mode='pull_request' WHERE project_key='fix'")
        conn.commit()
    # The worktree is gone before the resume: the tests cannot run, and this stage is all that is left.
    subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(worktree)],
                   check=True, capture_output=True)
    interrupted = jobs.utcnow() - timedelta(hours=25)
    job = jobs.enqueue(
        db_path, execution_kind.EXECUTION_KIND, project_key="fix",
        payload={execution_kind.EXEC_ID_KEY: "EXEC-FIX", execution_kind.LAST_HEARTBEAT_KEY: jobs.stamp(interrupted)},
    )

    outcome = _engine_run_handler(db_path, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED, outcome
    assert _one(db_path, "SELECT 1 FROM audit_events WHERE event_type='EXECUTION_DELIVERY_RESUMED'") is not None
    deliveries = _rows(db_path, "SELECT project_key FROM engine_jobs WHERE kind='delivery'")
    assert [row["project_key"] for row in deliveries] == ["fix"]


def test_an_execution_still_being_repaired_still_needs_the_window(tmp_path: Path) -> None:
    """The delivery stage is the exception: a RUNNING execution past the window still waits for the user."""
    from agi_maestro.engine import kinds

    repo, worktree, base, commit = _sanitized_execution_worktree(tmp_path)
    db_path = tmp_path / "database" / "auditor.db"
    _seed_execution_rows(db_path, repo=repo, worktree=worktree, base=base, commit=commit, status="RUNNING")
    interrupted = jobs.utcnow() - timedelta(hours=25)
    job = jobs.enqueue(
        db_path, execution_kind.EXECUTION_KIND, project_key="fix",
        payload={execution_kind.EXEC_ID_KEY: "EXEC-FIX", execution_kind.LAST_HEARTBEAT_KEY: jobs.stamp(interrupted)},
    )

    outcome = _engine_run_handler(db_path, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "24-hour window" in (outcome["reason"] or "")


# --- engine-b-7: a skipped scheduled audit queues no advisor report -----------------------------------------------


def test_a_skipped_scheduled_audit_queues_no_advisor_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unchanged repository would spend an advisor turn on the old run, every scheduled audit."""
    from agi_maestro.engine.audit import AUDIT_KIND
    from agi_maestro.engine.schedules import SCHEDULE_TRIGGER
    from test_weekly_advisor_report import _db as _advisor_db

    db_path = _advisor_db(tmp_path)
    _advisor_config(monkeypatch, {"backend": "claude", "model": "opus"})
    job = jobs.enqueue(db_path, AUDIT_KIND, project_key="svc1",
                       payload={"project_key": "svc1", "trigger": SCHEDULE_TRIGGER})

    assert advisor_report.enqueue_after_audit(
        db_path, job, {"status": "SKIPPED_NO_CHANGES", "run_id": "RUN-1"}
    ) is None
    assert advisor_report.enqueue_after_audit(
        db_path, job, {"status": "SKIPPED_AWAITING_REVIEW", "run_id": "RUN-1"}
    ) is None

    queued = advisor_report.enqueue_after_audit(db_path, job, {"status": "FINALIZED", "run_id": "RUN-1"})

    assert queued is not None and queued["kind"] == advisor_report.ADVISOR_REPORT_KIND
    assert _rows(db_path, "SELECT kind FROM engine_jobs WHERE kind=?", advisor_report.ADVISOR_REPORT_KIND)


# --- fix-2, fix-4, fix-5, fix-6: what a repository's tests are checked with ---------------------------------------


def test_a_repository_with_only_test_suffix_files_passes_the_unittest_pattern(tmp_path: Path, monkeypatch) -> None:
    repo = _manifest_repo(tmp_path, "suffixed", {
        "requirements.txt": "requests\n",
        "tests/auth_test.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n",
    })
    # No pytest anywhere: not configured, not declared and not importable where the tests run.
    monkeypatch.setattr(ci_check.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(ci_check.shutil, "which", lambda name, *args, **kwargs: f"/usr/local/bin/{name}")

    command, source = ci_check.detect_test_command(repo, venv_root=tmp_path)

    assert source == "detected-unittest"
    assert command[1:4] == ["-m", "unittest", "discover"]
    assert command[-2:] == ["-p", "*_test.py"]


@pytest.mark.parametrize(("folder", "file_name"), [("tests", "auth_test.py"), ("test", "test_auth.py")])
def test_the_unittest_command_runs_the_tests_of_a_folder_that_is_no_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str, file_name: str
) -> None:
    """Discovery from the root skips a ``tests/`` without ``__init__.py``: zero tests ran and nothing failed."""
    repo = _manifest_repo(tmp_path, "nopackage", {
        "requirements.txt": "requests\n",
        f"{folder}/{file_name}": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n"
                                 "        self.fail('this test ran')\n",
    })
    monkeypatch.setattr(ci_check.importlib.util, "find_spec", lambda name: None)

    command, source = ci_check.detect_test_command(repo, venv_root=tmp_path)
    done = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=120)

    assert source == "detected-unittest"
    assert done.returncode != 0
    assert "Ran 1 test" in done.stderr and "this test ran" in done.stderr


@pytest.mark.parametrize("two_stacks", [True, False])
def test_a_test_result_names_the_tested_stacks_its_command_did_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, two_stacks: bool
) -> None:
    """A repository that already has a workflow gets no CI finding, so the result itself must say it."""
    files = {
        "requirements.txt": "requests\n",
        "tests/__init__.py": "",
        "tests/test_a.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n",
    }
    if two_stacks:
        files["package.json"] = json.dumps({"scripts": {"test": "jest"}})
    repo = _manifest_repo(tmp_path, "noted", files)
    monkeypatch.setattr(ci_check.importlib.util, "find_spec", lambda name: None)
    command, source = ci_check.detect_test_command(repo, venv_root=tmp_path)

    result = ci_check.run_project_tests(repo, command, source=source, isolation="process")

    assert result["status"] == "PASSED", result
    note = "The repository also has node tests, which this test command does not run."
    assert result.get("note") == (note if two_stacks else None)
    row = {"run_id": "R", "exec_id": "E", "tests_json": json.dumps(result)}
    assert (note in auto_delivery._pr_body(row, {})) is two_stacks


def test_a_python_stack_without_tests_does_not_hide_a_node_test_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stray ``requirements.txt`` made a Node project's own test script invisible (ADR 0012 §3)."""
    _these_tools_are_installed(monkeypatch, "npm")
    repo = _manifest_repo(tmp_path, "polyglot", {
        "requirements.txt": "requests\n",  # the Python half has no tests at all
        "package.json": json.dumps({"scripts": {"test": "jest"}}),
        "src/app.test.js": "test('x', () => {});\n",
    })

    stack = ci_check.detect_stack(repo)
    command, source = ci_check.detect_test_command(repo)

    assert stack["stack"] == "node"
    assert stack["has_tests"] is True
    assert source == "detected" and command[1:] == ["test"]


def test_a_python_stack_with_tests_keeps_its_priority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The fixed order is kept for stacks that have tests: Python first, then Node."""
    _these_tools_are_installed(monkeypatch, "npm")
    repo = _manifest_repo(tmp_path, "bothtested", {
        "requirements.txt": "requests\n",
        "tests/test_a.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n",
        "package.json": json.dumps({"scripts": {"test": "jest"}}),
    })

    assert ci_check.detect_stack(repo)["stack"] == "python"


def test_the_ci_finding_says_which_stack_is_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One workflow runs one stack's tests; the finding names the other instead of implying coverage (ADR 0014 §2)."""
    monkeypatch.setattr(ci_check, "_is_github_repo", lambda repo: True)
    repo = _manifest_repo(tmp_path, "twostack", {
        "requirements.txt": "requests\n",
        "tests/test_a.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n",
        "package.json": json.dumps({"scripts": {"test": "jest"}}),
    })

    info = ci_check.ci_missing(repo)

    assert info is not None
    assert "python" in info["recommendation"]
    assert "also has node tests, which this workflow does not run" in info["recommendation"]


def test_the_windows_gradle_wrapper_is_the_test_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A project shipping ``gradlew.bat`` has a working wrapper; a missing global Gradle is not its problem."""
    _these_tools_are_installed(monkeypatch, "cmd")
    monkeypatch.setattr(ci_check.osplatform, "IS_WINDOWS", True)
    repo = _manifest_repo(tmp_path, "gradleb", {"build.gradle": "plugins { id 'java' }\n",
                                                "gradlew.bat": "@echo off\n"})

    command, source = ci_check.detect_test_command(repo)

    assert source == "detected"
    assert command == ["cmd", "/c", "gradlew.bat", "test"]
    # The container is Linux and offline: no wrapper can download there, so the image's own Gradle runs, whether or
    # not the repository also ships the shell script.
    assert ci_check.container_command(command, "java") == ["gradle", "test"]
    assert ci_check.container_command(["./gradlew", "test"], "java") == ["gradle", "test"]
    # An image the project brings may hold the wrapper's distribution: there the project's own script runs.
    assert ci_check.container_command(command, "java", own_image=True) == ["./gradlew", "test"]
    assert ci_check.container_command(["./gradlew", "test"], "java", own_image=True) == ["./gradlew", "test"]
    assert ci_check.base_test_image(repo, command) == "gradle:8-jdk21"


def test_the_windows_maven_wrapper_is_the_test_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _these_tools_are_installed(monkeypatch, "cmd")
    monkeypatch.setattr(ci_check.osplatform, "IS_WINDOWS", True)
    repo = _manifest_repo(tmp_path, "mvnb", {"pom.xml": "<project></project>\n", "mvnw.cmd": "@echo off\n"})

    command, source = ci_check.detect_test_command(repo)

    assert source == "detected" and command == ["cmd", "/c", "mvnw.cmd", "test"]
    assert ci_check.container_command(command, "java") == ["mvn", "test"]
    assert ci_check.container_command(["./mvnw", "test"], "java") == ["mvn", "test"]
    assert ci_check.base_test_image(repo, command).startswith("maven:")


def test_the_test_environment_turns_ci_on_and_keeps_what_it_finds() -> None:
    """Without ``CI`` the watchers (vitest, react-scripts) never exit: the run would only time out (ADR 0012 §5)."""
    for environment in (ci_check.project_test_environment({}), ci_check.container_test_environment({})):
        assert environment["CI"] == "true"

    for environment in (ci_check.project_test_environment({"CI": "false"}),
                        ci_check.container_test_environment({"CI": "1"})):
        assert environment["CI"] in ("false", "1")


def test_every_repository_shape_gets_the_test_command_it_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One table for the shapes the release audit named: what is detected, and what is said about the rest.

    A repository with two real stacks is checked by one command, and the CI finding names the stack it does not run.
    """
    _these_tools_are_installed(monkeypatch, "python", "cmd", "npm")
    monkeypatch.setattr(ci_check.importlib.util, "find_spec", lambda name: None)  # no pytest in these projects
    monkeypatch.setattr(ci_check, "_is_github_repo", lambda repo: True)

    python_tests = {"requirements.txt": "requests\n",
                    "tests/auth_test.py": "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n"
                                          "        pass\n"}
    node_plus_python = {"requirements.txt": "requests\n",  # the Python half has no tests
                        "package.json": json.dumps({"scripts": {"test": "jest"}})}

    monkeypatch.setattr(ci_check.osplatform, "IS_WINDOWS", True)
    java_wrappers = {"build.gradle": "plugins { id 'java' }\n", "gradlew.bat": "@echo off\n"}

    # (name, files, the arguments after the executable, the source the detection reports)
    cases: list[tuple[str, dict[str, str], list[str], str]] = [
        ("python-suffix-tests", python_tests,
         ["-m", "unittest", "discover", "-v", "-s", "tests", "-p", "*_test.py"], "detected-unittest"),
        ("node-with-stray-requirements", node_plus_python, ["test"], "detected"),
        ("java-bat-wrapper", java_wrappers, ["/c", "gradlew.bat", "test"], "detected"),
    ]
    for name, files, expected, source in cases:
        repo = _manifest_repo(tmp_path, name, files)
        command, detected_source = ci_check.detect_test_command(repo, venv_root=tmp_path)
        assert detected_source == source, (name, detected_source)
        assert command[1:] == expected, (name, command)

    # Two real stacks: the Python one is detected (the fixed order) and the finding says the Node one is not run.
    both = _manifest_repo(tmp_path, "both", {**python_tests, **node_plus_python})
    assert ci_check.detect_stack(both)["stack"] == "python"
    info = ci_check.ci_missing(both)
    assert info is not None and "also has node tests, which this workflow does not run" in info["recommendation"]


def test_the_first_table_of_a_new_installation_looks_for_the_clis_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`models setup` as the first command answered "run `agimaestro models setup`": nothing had looked for a CLI."""
    from agi_maestro import cli, discovery

    looked: list[Path] = []
    said: list[str] = []
    monkeypatch.setattr(discovery, "latest_snapshot", lambda db_path: object() if looked else None)
    monkeypatch.setattr(discovery, "take_snapshot", lambda db_path: looked.append(db_path))

    cli._take_first_snapshot(tmp_path / "x.db", said.append)
    cli._take_first_snapshot(tmp_path / "x.db", said.append)  # there is one now

    assert looked == [tmp_path / "x.db"]
    assert said == ["Looking for the agent CLIs on this computer..."]


def test_a_look_for_the_clis_that_fails_is_said_and_stops_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import cli, discovery

    def refuse(db_path: Path) -> None:
        raise RuntimeError("no backend at all")

    said: list[str] = []
    monkeypatch.setattr(discovery, "latest_snapshot", lambda db_path: None)
    monkeypatch.setattr(discovery, "take_snapshot", refuse)

    cli._take_first_snapshot(tmp_path / "x.db", said.append)
    cli._take_first_snapshot(tmp_path / "x.db")  # an Engine job without a progress line

    assert said[-1] == "The agent CLIs could not be looked for: RuntimeError: no backend at all"
