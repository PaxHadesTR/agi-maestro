"""The E3 eligibility decision is visible everywhere a user looks (ADR 0014 §3, step 7 follow-up).

``RepairWorker._e3_eligibility`` decides per finding whether the repro-first phase runs and returns the first failed
gate's reason. Before this, that reason was only on the finding's repair record: a HIGH finding executed as plain E2
because its run's profile does not list E3 left nothing in the execution output, the events or the report to say so.

The decision now rides on the per-finding execution result (``e3: {"eligible": bool, "reason": str}``), is recorded
once as an ``E3_ELIGIBILITY`` event, is printed as one line by ``execute-approved``, is written into the pull request
body, and the report's Scope section says E3 is not in a profile that does not list it.

Every model call, test run and container run is faked through the E3 repro tests' own fakes (``test_e3_repro``) and
the repair-loop fixtures (``test_repair_loop``); the delivery test uses the ``env`` fixture of
``test_auto_delivery``. No test starts Docker, pytest or an agent CLI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import auto_delivery, cli, repair  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.review import _scope_section  # noqa: E402
from test_auto_delivery import _insert, env  # noqa: E402,F401 - the delivery fake
from test_e3_repro import (  # noqa: E402
    FINDING_ID,
    GREEN_JUNIT,
    RED_JUNIT,
    FakeContainerPytest,
    FakeTests,
    FakeWriter,
    _e3_finding,
    _fake_reviewer,
    _fix_calculator,
    _passed,
    _run,
    _setup,
    _write_repro,
)

# The exact reason the profile gate returns for a run whose resolved profile lists E1 and E2 only.
PROFILE_REASON = "the run's resolved profile does not list E3 in its evidence (E1, E2)"
NOT_IN_PROFILE = "not in this profile; use pre-release or security-deep for repro-first fixes"


def _events(db_path: Path, event_type: str) -> list[dict[str, Any]]:
    """The details of every event of one type, in the order they were recorded."""
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (event_type,)
        ).fetchall()
    return [json.loads(row["details"]) for row in rows]


# --- the per-finding result, the event and the text line -------------------------------------------------------


def test_a_finding_from_a_profile_without_e3_carries_the_reason_in_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A HIGH finding of a ``standard`` run is repaired as E2, and the result says why repro-first did not run."""
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None, profile="standard")

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    assert result["findings"][0]["e3"] == {"eligible": False, "reason": PROFILE_REASON}


def test_the_decision_is_recorded_once_as_an_e3_eligibility_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The event names the finding, ``eligible`` and the reason, and is recorded once for the decision."""
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None, profile="standard")

    _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    events = _events(db_path, "E3_ELIGIBILITY")
    assert len(events) == 1
    assert events[0]["finding_id"] == FINDING_ID
    assert events[0]["eligible"] is False
    assert events[0]["reason"] == PROFILE_REASON


def test_the_text_line_names_the_finding_and_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line ``execute-approved`` prints is the same sentence the pull request body carries."""
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None, profile="standard")

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert repair.e3_not_run_lines(result["findings"]) == [
        f"{FINDING_ID}: repaired as E2; repro-first did not run: {PROFILE_REASON}"
    ]


def test_execute_approved_prints_the_line_for_a_finding_that_was_not_eligible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command prints the line next to its JSON document, so the decision is never silent."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py", "execute-approved", "--project", "p", "--approval-token", "TOKEN-1"])
    monkeypatch.setattr(
        cli, "resolve_execution_approval", lambda *args, **kwargs: ("TOKEN-1", {"mode": "human_terminal"})
    )
    monkeypatch.setattr(cli, "execute_approved_findings", lambda *args, **kwargs: {
        "exec_id": "EXEC-1", "project_key": "p", "run_id": "R1", "status": "COMPLETED",
        "findings": [
            {"finding_id": FINDING_ID, "status": "VERIFIED",
             "e3": {"eligible": False, "reason": PROFILE_REASON}},
        ],
    })

    cli.main()

    captured = capsys.readouterr()
    assert f"{FINDING_ID}: repaired as E2; repro-first did not run: {PROFILE_REASON}" in captured.out
    assert '"exec_id": "EXEC-1"' in captured.out  # the JSON document is still printed


# --- an eligible finding ----------------------------------------------------------------------------------------


def test_an_eligible_finding_reports_eligible_with_an_empty_reason_and_no_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``pre-release`` finding that gets its repro reports ``eligible: true`` and prints no "did not run" line."""
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}, {"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    assert result["findings"][0]["e3"] == {"eligible": True, "reason": ""}
    assert repair.e3_not_run_lines(result["findings"]) == []
    events = _events(db_path, "E3_ELIGIBILITY")
    assert len(events) == 1
    assert events[0]["finding_id"] == FINDING_ID
    assert events[0]["eligible"] is True and events[0]["reason"] == ""


# --- the report's Scope section ---------------------------------------------------------------------------------


def test_the_scope_section_says_e3_is_not_in_a_standard_profile() -> None:
    text = "\n".join(_scope_section({"profile": "standard", "profile_hash": "abc"}))
    assert NOT_IN_PROFILE in text


def test_the_scope_section_does_not_say_e3_is_missing_from_pre_release() -> None:
    text = "\n".join(_scope_section({"profile": "pre-release", "profile_hash": "abc"}))
    assert NOT_IN_PROFILE not in text


# --- the pull request body --------------------------------------------------------------------------------------


def test_the_pr_body_names_the_finding_whose_repro_first_phase_did_not_run(env: dict[str, Any]) -> None:
    """The delivered PR says the fix is E2 and why, with the same line the command prints."""
    with connect(env["db"]) as conn:
        _insert(conn, "findings", {
            "finding_id": FINDING_ID, "project_key": "p", "run_id": "R1", "last_seen_run_id": "R1",
            "first_seen_run_id": "R1", "lifecycle": "RESOLVED", "severity": "HIGH",
            "title": "Divide by zero", "verification_status": "VERIFIED", "remediation_safe": 1,
            "fingerprint": "fp-e3-1", "confidence": "LIKELY", "category": "BUG",
        })
        _insert(conn, "finding_repair_records", {
            "exec_id": "E1", "finding_id": FINDING_ID, "status": "VERIFIED", "attempts_json": "[]",
            "e3_json": json.dumps({"eligible": False, "reason": PROFILE_REASON}),
        })
        conn.commit()
        row = conn.execute("SELECT * FROM execution_runs WHERE exec_id='E1'").fetchone()

    details = auto_delivery._pr_details(env["db"], row, env["repo"], env["sha"])
    assert details["e3_not_run"] == [{"id": FINDING_ID, "reason": PROFILE_REASON}]
    body = auto_delivery._pr_body(row, {"pr_details": details, "mode": "pull_request", "merge_blockers": []})
    assert f"{FINDING_ID}: repaired as E2; repro-first did not run: {PROFILE_REASON}" in body


def test_the_pr_body_has_no_e3_section_when_every_finding_was_eligible(env: dict[str, Any]) -> None:
    """An eligible finding's PR body carries no "repaired as E2" section."""
    with connect(env["db"]) as conn:
        _insert(conn, "findings", {
            "finding_id": FINDING_ID, "project_key": "p", "run_id": "R1", "last_seen_run_id": "R1",
            "first_seen_run_id": "R1", "lifecycle": "RESOLVED", "severity": "HIGH",
            "title": "Divide by zero", "verification_status": "VERIFIED", "remediation_safe": 1,
            "fingerprint": "fp-e3-2", "confidence": "LIKELY", "category": "BUG",
        })
        _insert(conn, "finding_repair_records", {
            "exec_id": "E1", "finding_id": FINDING_ID, "status": "VERIFIED", "attempts_json": "[]",
            "e3_json": json.dumps({"eligible": True, "reason": ""}),
        })
        conn.commit()
        row = conn.execute("SELECT * FROM execution_runs WHERE exec_id='E1'").fetchone()

    details = auto_delivery._pr_details(env["db"], row, env["repo"], env["sha"])
    assert details["e3_not_run"] == []
    body = auto_delivery._pr_body(row, {"pr_details": details, "mode": "pull_request", "merge_blockers": []})
    assert "repro-first did not run" not in body


def test_when_repro_phase_ran_and_did_not_establish_e3_event_and_line_reflect_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An eligible finding whose repro phase failed records E3_NOT_ESTABLISHED and says did not establish E3."""
    from agi_maestro.repair_settings import RepairSettings

    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=FakeWriter([{"edit": _write_repro}, {"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
        settings=RepairSettings(repro_max_candidates=1, max_attempts=1),
    )

    assert result["status"] == "COMPLETED"
    events = _events(db_path, "E3_NOT_ESTABLISHED")
    assert len(events) == 1
    assert events[0]["finding_id"] == FINDING_ID
    assert "NOT_RED" in events[0]["reason"] or "not red" in events[0]["reason"].lower()

    lines = repair.e3_not_run_lines(result["findings"])
    assert len(lines) == 1
    assert lines[0].startswith(f"{FINDING_ID}: repaired as E2; repro-first did not establish E3: ")
    assert "did not run" not in lines[0]
