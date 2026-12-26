"""A verifier-discovered finding is re-verified against its own author, not against the run's primary model.

ADR 0011 §3: the author of a finding is the model that produced it. A primary-origin candidate's author is the
run's primary model; a verifier-discovered candidate's author is the verifier of the verification run that
discovered it. The follow-up verification therefore dispatches to a model independent of the discovering verifier
(never the discovering model line), and finalization records the level of the follow-up verifier against that
author. A mixed run requires independence from every author, and an author that cannot be resolved fails closed.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import verification as v  # noqa: E402
from agi_maestro.backends.base import AttestationLevel, Eligibility, ModelInfo  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.dispatcher import Candidate  # noqa: E402
from agi_maestro.verification import VerificationWorker  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    _models_from_table,
    add_routing_table,
    add_snapshot,
    agy_backend,
    make_result,
    vibe_backend,
)
from test_verification_stuck_states import F1, F2, RUN, _one, _seed, _verdict  # noqa: E402
from test_verification_trust import _disc_flow  # noqa: E402

DISC = {**F1, "finding_id": "F-ST-D", "fingerprint": "fp-st-d", "title": "Missing upper bound",
        "line_start": 4, "line_end": 4, "evidence": "    return True"}
FOLLOWUP_SESSION = "22222222-3333-4444-8555-666666666666"
GLM_VERIFIER = "vibe:glm-5-3"
GEMINI_VERIFIER = "agy:gemini-4-argon-medium"
GEMINI_OTHER_LINE = "agy:gemini-4-neon-high"

# The discovering verifier's line is the only verifier the table offers: the follow-up has nowhere independent to go.
GLM_ONLY_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": [GLM_VERIFIER],
    "CATASTROPHIC": [GLM_VERIFIER],
}
# The discovering verifier is a gemini model, and the follow-up can only reach another gemini line: LINE.
LINE_TABLE = {
    "ENTRY": ["vibe:deepseek-v4-flash"],
    "STANDARD": ["vibe:deepseek-v4-flash"],
    "CRITICAL": [GEMINI_VERIFIER, GEMINI_OTHER_LINE],
    "CATASTROPHIC": [GEMINI_OTHER_LINE],
}


def _followup_answer(ref: str) -> Any:
    """The follow-up verifier's answer for the discovered candidate, on ``ref``."""
    evidence = {"file_path": "src/payment.py", "line_start": 4, "line_end": 4, "symbol": "charge",
                "excerpt": "    return True"}
    return make_result(
        ref,
        payload={"verification_results": [_verdict("F-ST-D", source_evidence=evidence)]},
        session_id=FOLLOWUP_SESSION,
    )


def _first_round(
    tmp_path: Path,
    *,
    table: dict[str, list[str]],
    primary_model: str,
    primary_attestation: str,
    answer_backend: str,
) -> tuple[Path, str]:
    """One verification round on ``table``: it confirms F1, rejects F2 and discovers DISC."""
    db_path = _seed(tmp_path, [F1, F2])
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET primary_model=?, primary_model_attestation=? WHERE run_id=?",
            (primary_model, primary_attestation, RUN),
        )
        conn.commit()
    add_routing_table(db_path, table)
    add_snapshot(db_path, _models_from_table(table))
    payload = {"verification_results": [_verdict("F-ST-1"), _verdict("F-ST-2", "REJECTED")],
               "verifier_discovered_findings": [DISC]}
    backends: dict[str, Any] = {"vibe": vibe_backend(), "agy": agy_backend()}
    backends[answer_backend] = vibe_backend([payload]) if answer_backend == "vibe" else agy_backend([payload])
    res = VerificationWorker(db_path, backends=backends).process_one_job()
    assert res is not None and res["finalize"]["followup_verification_run_id"], res
    return db_path, res["finalize"]["followup_verification_run_id"]


def _discovering_run_id(db_path: Path) -> str:
    """The verification run that discovered the DISC candidate."""
    row = _one(db_path, "SELECT discovered_in_verification_run_id FROM candidate_findings "
                        "WHERE candidate_finding_id='F-ST-D'")
    assert row is not None and row[0]
    return str(row[0])


# --- the follow-up verifier is independent of the discovering verifier ------------------------------------------

def test_a_discovered_finding_is_never_reverified_by_the_discovering_line(tmp_path: Path) -> None:
    db_path, follow = _disc_flow(tmp_path)
    assert follow.endswith("-DISC")
    vibe = vibe_backend()
    agy = agy_backend([_followup_answer(GEMINI_VERIFIER)])

    res = VerificationWorker(db_path, backends={"vibe": vibe, "agy": agy}).process_one_job()

    assert res is not None and res["verification_run_id"] == follow, res
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    # The discovering GLM verifier is skipped before dispatch, and the gemini candidate answers.
    assert vibe.requests == []
    assert [request.model_ref for request in agy.requests] == [GEMINI_VERIFIER]


def test_a_discovered_finding_with_only_the_discovering_line_fails_closed(tmp_path: Path) -> None:
    db_path, follow = _first_round(
        tmp_path, table=GLM_ONLY_TABLE, primary_model="gemini-4-hydrogen-high",
        primary_attestation="RUNTIME_ATTESTED", answer_backend="vibe",
    )
    assert follow.endswith("-DISC")
    vibe = vibe_backend()
    agy = agy_backend()

    res = VerificationWorker(db_path, backends={"vibe": vibe, "agy": agy}).process_one_job()

    assert res is not None and res["status"] == "FAILED", res
    assert res["error_code"] == "BLOCKED_ATTESTATION"
    assert "independence" in str(res["error_message"]).lower()
    # Nothing was dispatched: the discovering line is the only candidate, and it is never re-used.
    assert vibe.requests == [] and agy.requests == []
    assert _one(db_path, "SELECT status FROM verification_dispatch_queue WHERE verification_run_id=?",
                follow) == ("FAILED",)


# --- the recorded level is the follow-up verifier against the author --------------------------------------------

def test_the_level_is_the_followup_verifier_against_the_discovering_verifier(tmp_path: Path) -> None:
    db_path, follow = _disc_flow(tmp_path)

    res = VerificationWorker(
        db_path, backends={"vibe": vibe_backend(), "agy": agy_backend([_followup_answer(GEMINI_VERIFIER)])}
    ).process_one_job()

    assert res is not None and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    # gemini vs the discovering GLM verifier is FAMILY; gemini vs the gemini primary model would only be LINE.
    assert _one(db_path, "SELECT model_independent, model_independence_level FROM findings "
                         "WHERE finding_id='F-ST-D'") == (1, "FAMILY")
    assert _one(db_path, "SELECT independence_level FROM audit_verification_runs WHERE verification_run_id=?",
                follow) == ("FAMILY",)


def test_the_level_is_line_when_the_followup_verifier_is_another_line_of_the_author_family(tmp_path: Path) -> None:
    db_path, follow = _first_round(
        tmp_path, table=LINE_TABLE, primary_model="vibe:deepseek-v4-flash",
        primary_attestation="CLI_STREAM", answer_backend="agy",
    )
    vibe = vibe_backend()
    agy = agy_backend([_followup_answer(GEMINI_OTHER_LINE)])

    res = VerificationWorker(db_path, backends={"vibe": vibe, "agy": agy}).process_one_job()

    assert res is not None and res["verification_run_id"] == follow, res
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    # The discovering verifier is gemini-4-argon; the follow-up runs on gemini-4-neon: another line, same family.
    assert [request.model_ref for request in agy.requests] == [GEMINI_OTHER_LINE]
    assert _one(db_path, "SELECT model_independent, model_independence_level FROM findings "
                         "WHERE finding_id='F-ST-D'") == (1, "LINE")


# --- an unresolvable author fails closed ------------------------------------------------------------------------

@pytest.mark.parametrize("column, value", [
    ("verifier_attestation_status", "REQUESTED_ONLY"),
    ("verifier_model_id", None),
])
def test_a_discovering_run_without_an_attested_verifier_fails_closed(
    tmp_path: Path, column: str, value: str | None
) -> None:
    db_path, _follow = _disc_flow(tmp_path)
    discovering = _discovering_run_id(db_path)
    with connect(db_path) as conn:
        conn.execute(
            f"UPDATE audit_verification_runs SET {column}=? WHERE verification_run_id=?",
            (value, discovering),
        )
        conn.commit()
    vibe = vibe_backend()
    agy = agy_backend()

    res = VerificationWorker(db_path, backends={"vibe": vibe, "agy": agy}).process_one_job()

    assert res is not None and res["status"] == "FAILED", res
    assert res["error_code"] == "BLOCKED_ATTESTATION"
    assert "independence" in str(res["error_message"]).lower()
    assert vibe.requests == [] and agy.requests == []


# --- primary-origin findings keep the run's primary model as their author ---------------------------------------

def test_primary_origin_findings_keep_the_run_primary_model_as_their_author(tmp_path: Path) -> None:
    db_path, _follow = _disc_flow(tmp_path)

    # The first round's findings are primary-origin: their author is the run's primary model (gemini), so the GLM
    # verifier is FAMILY-independent of it, exactly as before.
    assert _one(db_path, "SELECT model_independent, model_independence_level FROM findings "
                         "WHERE finding_id='F-ST-1'") == (1, "FAMILY")


def test_author_attested_model_resolves_the_discovering_verifier(tmp_path: Path) -> None:
    from agi_maestro.dispatch_bridge import author_attested_model

    db_path, _follow = _disc_flow(tmp_path)
    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (RUN,)).fetchone()
        disc = conn.execute("SELECT * FROM candidate_findings WHERE candidate_finding_id='F-ST-D'").fetchone()
        primary = conn.execute("SELECT * FROM candidate_findings WHERE candidate_finding_id='F-ST-1'").fetchone()

    author = author_attested_model(db_path, run, disc)
    assert author is not None
    assert (author.family, author.line, author.attestation) == ("glm", "glm-5-3", AttestationLevel.CLI_STREAM)

    author = author_attested_model(db_path, run, primary)
    assert author is not None and (author.family, author.line) == ("gemini", "gemini-4-hydrogen")


# --- a mixed run requires independence from every author --------------------------------------------------------

def _candidate(ref: str, family: str, line: str) -> Candidate:
    return Candidate(
        ref=ref,
        info=ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line),
        eligibility=Eligibility.ACTIVE,
    )


def test_a_mixed_run_requires_independence_from_every_author(tmp_path: Path) -> None:
    db_path, _follow = _disc_flow(tmp_path)
    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (RUN,)).fetchone()
        disc = dict(conn.execute("SELECT * FROM candidate_findings WHERE candidate_finding_id='F-ST-D'").fetchone())
        primary = dict(conn.execute("SELECT * FROM candidate_findings "
                                    "WHERE candidate_finding_id='F-ST-1'").fetchone())

    authors, problem = v.candidate_authors(db_path, run, [primary, disc])

    assert problem == ""
    assert [(author.family, author.line) for author in authors] == [
        ("gemini", "gemini-4-hydrogen"), ("glm", "glm-5-3"),
    ]
    backends = {"vibe": vibe_backend(), "agy": agy_backend()}
    ranked = [
        _candidate(GLM_VERIFIER, "glm", "glm-5-3"),                       # the discovering verifier's own line
        _candidate(GEMINI_VERIFIER, "gemini", "gemini-4-argon"),          # LINE of one author, FAMILY of the other
        _candidate("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),  # the primary's own line
    ]

    kept = v._line_independent_of_every_author(ranked, authors, backends)

    assert [candidate.ref for candidate in kept] == [GEMINI_VERIFIER]


# --- a multi-pass primary audit: every pass model authored the run's PRIMARY candidates --------------------------

PASS_AUTHOR = "gemini-4-argon-medium"          # the run's second primary pass ran on this model
PASS_CONVERSATION = "33333333-4444-4555-8666-777777777777"


def _add_finished_pass(db_path: Path, *, model: str = PASS_AUTHOR,
                       attestation: str | None = "RUNTIME_ATTESTED") -> None:
    """Record one more finished primary pass of the run, on another model, as migration 54 keeps it."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_primary_passes(
                   run_id, pass_name, status, model, attestation_status, conversation_id, candidates_json
               ) VALUES(?, 'security', 'FINISHED', ?, ?, ?, '[]')""",
            (RUN, model, attestation, PASS_CONVERSATION if attestation else None),
        )
        conn.commit()


def _run_and_primary_candidate(db_path: Path) -> tuple[Any, dict[str, Any]]:
    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (RUN,)).fetchone()
        primary = dict(conn.execute("SELECT * FROM candidate_findings "
                                    "WHERE candidate_finding_id='F-ST-1'").fetchone())
    return run, primary


def test_a_primary_candidate_is_authored_by_every_finished_pass_model(tmp_path: Path) -> None:
    """A three-pass run can accept different passes on different models (ADR 0015 §3).

    ``audit_runs.primary_model`` names one pass only, but every pass that finished produced candidates, so every one
    of its models is an author: a model that verifies findings of a pass it ran itself is not independent of them.
    """
    db_path, _follow = _disc_flow(tmp_path)
    _add_finished_pass(db_path)
    run, primary = _run_and_primary_candidate(db_path)

    authors, problem = v.candidate_authors(db_path, run, [primary])

    assert problem == ""
    assert [(author.family, author.line) for author in authors] == [
        ("gemini", "gemini-4-hydrogen"), ("gemini", "gemini-4-argon"),
    ]
    backends = {"vibe": vibe_backend(), "agy": agy_backend()}
    ranked = [
        _candidate("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),  # the second pass's own line
        _candidate(GEMINI_OTHER_LINE, "gemini", "gemini-4-neon"),             # another line of the same family
        _candidate(GLM_VERIFIER, "glm", "glm-5-3"),                           # another family than both
    ]

    kept = v._line_independent_of_every_author(ranked, authors, backends)

    # The model that ran the security pass can no longer verify the security candidates as FAMILY-independent.
    assert [candidate.ref for candidate in kept] == [GEMINI_OTHER_LINE, GLM_VERIFIER]


def test_a_single_model_installation_keeps_the_one_author(tmp_path: Path) -> None:
    """Every pass on the run's primary model is one author, so a single-family installation still verifies."""
    db_path, _follow = _disc_flow(tmp_path)
    _add_finished_pass(db_path, model="gemini-4-hydrogen-high")
    run, primary = _run_and_primary_candidate(db_path)

    authors, problem = v.candidate_authors(db_path, run, [primary])

    assert problem == ""
    assert [(author.family, author.line) for author in authors] == [("gemini", "gemini-4-hydrogen")]


def test_a_pass_row_without_a_recorded_attestation_keeps_todays_behaviour(tmp_path: Path) -> None:
    """A row written before migration 54 names no attestation: it is left out, and the run's model stays the author."""
    db_path, _follow = _disc_flow(tmp_path)
    _add_finished_pass(db_path, attestation=None)
    run, primary = _run_and_primary_candidate(db_path)

    authors, problem = v.candidate_authors(db_path, run, [primary])

    assert problem == ""
    assert [(author.family, author.line) for author in authors] == [("gemini", "gemini-4-hydrogen")]
