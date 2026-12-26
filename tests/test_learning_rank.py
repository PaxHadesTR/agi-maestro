"""Learning from decisions, part B: the ranking and the routing (ADR 0016 §5).

The tests replay a synthetic history deterministically. The learned score orders a held-out labelled set no worse
than severity alone (the metric is the number of APPLIED findings in the top-k), the global prior gives way to the
project's own rate at ten decisions, a CRITICAL finding and one with runtime signals never drop below their
severity's band, and the routing order follows the aggregated verified-fix success while a pair under five samples
keeps its routing order and no candidate is removed.

The routing tests also pin the review's fixes: every writer that attempted a repair is a sample of it, a measured 0%
never jumps ahead of an unmeasured candidate, writers are compared without case, two checks of one family share their
history, the repair loop and the escalation walk both walk the measured order, and the pinned escalation fallback
follows that order instead of the snapshot's. The ranking tests cover the pattern (the same check, the exact file and
the similar-finding group) and the read surfaces: the MCP listing, the HTTP listing and the documented example.

Nothing here starts a model, a tool binary, a container or an agent CLI: the similarity provider is the deterministic
one, the repository is a throw-away directory under ``tmp_path``, and the configuration is the test's own (the
machine's ``config.toml`` is never read).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, learning  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.dispatch_bridge import escalation_candidates, pinned_escalation_candidates  # noqa: E402
from agi_maestro.engine.api import EngineApi  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.model_policy import ModelRoutingRequest, TaskType, route_model  # noqa: E402
from agi_maestro.repair import RepairWorker, pin_decision  # noqa: E402
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from agi_maestro.review import generate_review_report, list_project_findings  # noqa: E402
from agi_maestro.runtime_signals import usage as runtime_usage  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402

PROJECT_KEY = "svc"
OTHER_PROJECT = "other"
RUN = "RUN-RANK-1"
OTHER_RUN = "RUN-RANK-OTHER"
HELD_RUN = "RUN-RANK-HELD"
# Two checks of two families: one the user applies, one the user dismisses.
APPLIED_CHECK = "BUG-LOGIC"
DISMISSED_CHECK = "STYLE-NAMING"
# A fixed clock, so a document's timestamp is a fact of the test and never of the day it runs on.
NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)


# --- fixtures ---------------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_real_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reads the machine's ``config.toml``: the ``[learning]`` section is the test's own."""
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _seed(tmp_path: Path) -> Path:
    """A throw-away database with two projects, three runs and the repository the findings cite."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "app.py").write_text("def retry(fn):\n    return fn()\n", encoding="utf-8")
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        for key, name in ((PROJECT_KEY, "Service"), (OTHER_PROJECT, "Other")):
            conn.execute(
                "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                "VALUES(?, ?, ?, ?)",
                # Each project has its own repository path (repo_path is unique); the findings cite the first.
                (key, name, str(repo) if key == PROJECT_KEY else str(tmp_path / f"repo-{key}"), f"agy-{key}"),
            )
        _add_run(conn, RUN, PROJECT_KEY)
        _add_run(conn, OTHER_RUN, OTHER_PROJECT)
        _add_run(conn, HELD_RUN, PROJECT_KEY)
        conn.commit()
    return db_path


def _add_run(conn: Any, run_id: str, project_key: str) -> None:
    """One finished run: the listing reads the findings, never the run's status."""
    conn.execute(
        """INSERT INTO audit_runs(run_id, project_key, trigger_source, status, primary_model,
               primary_model_attestation) VALUES(?,?,?,?,?,?)""",
        (run_id, project_key, "manual", "COMPLETED", "gemini-4-hydrogen-high", "RUNTIME_ATTESTED"),
    )


def _insert_finding(conn: Any, finding_id: str, run_id: str, **overrides: Any) -> None:
    """One canonical finding of a run, with the fields a pattern and a rank read."""
    values: dict[str, Any] = {
        "finding_id": finding_id,
        "project_key": PROJECT_KEY,
        "run_id": run_id,
        "fingerprint": f"fp-{finding_id}",
        "title": f"The defect {finding_id}",
        "category": "correctness",
        "check_id": APPLIED_CHECK,
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "file_path": "src/app.py",
        "line_start": 4,
        "line_end": 5,
        "evidence": "except Exception: pass",
        "impact": "A failure is silently ignored.",
        "recommendation": "Log and re-raise.",
        "lifecycle": "OPEN",
        "verification_status": "VERIFIED",
        "execution_eligible": 1,
        "first_seen_run_id": run_id,
        "last_seen_run_id": run_id,
        "evidence_hash": f"ev-{finding_id}",
        "file_blob_hash": "blob-1",
        "rubric_source": None,
        "tool_evidence_json": None,
        "origin": "agent",
    }
    values.update(overrides)
    conn.execute(
        """INSERT INTO findings(
               finding_id, project_key, run_id, fingerprint, title, category, check_id,
               severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
               lifecycle, verification_status, execution_eligible, first_seen_run_id, last_seen_run_id,
               evidence_hash, file_blob_hash, rubric_source, tool_evidence_json, origin
           ) VALUES(
               :finding_id, :project_key, :run_id, :fingerprint, :title, :category, :check_id,
               :severity, :confidence, :file_path, :line_start, :line_end, :evidence, :impact, :recommendation,
               :lifecycle, :verification_status, :execution_eligible, :first_seen_run_id, :last_seen_run_id,
               :evidence_hash, :file_blob_hash, :rubric_source, :tool_evidence_json, :origin)""",
        values,
    )


def _decide(
    conn: Any,
    *,
    finding_id: str,
    run_id: str,
    decision: str,
    channel: str = "terminal",
    created_at: str = "2026-12-01 10:00:00",
) -> None:
    """One decision of the synthetic history, with the channel the server would have set."""
    conn.execute(
        """INSERT INTO decisions(finding_id, run_id, decision, actor, channel, superseded, created_at)
           VALUES(?, ?, ?, 'user', ?, 0, ?)""",
        (finding_id, run_id, decision, channel, created_at),
    )


def _history(
    db_path: Path,
    *,
    check_id: str,
    applies: int = 0,
    dismissals: int = 0,
    tag: str = "h",
    channel: str = "terminal",
    project_key: str = PROJECT_KEY,
    run_id: str = RUN,
) -> None:
    """``applies`` APPLY and ``dismissals`` DISMISS decisions for one check, each on its own finding.

    Every finding is in its own file, so the history is a history of the *check*: a held-out finding of another file
    reads the project's rate for the check and not a pattern of its own.
    """
    with connect(db_path) as conn:
        for index in range(applies):
            finding_id = f"H-{tag}-A-{index}"
            _insert_finding(
                conn, finding_id, run_id, project_key=project_key, check_id=check_id,
                file_path=f"src/{tag}_a{index}.py", title=f"History {tag} applied {index}",
            )
            _decide(conn, finding_id=finding_id, run_id=run_id, decision="APPLY", channel=channel)
        for index in range(dismissals):
            finding_id = f"H-{tag}-D-{index}"
            _insert_finding(
                conn, finding_id, run_id, project_key=project_key, check_id=check_id,
                file_path=f"src/{tag}_d{index}.py", title=f"History {tag} dismissed {index}",
            )
            _decide(conn, finding_id=finding_id, run_id=run_id, decision="DISMISS", channel=channel)
        conn.commit()


def _held_out(db_path: Path, *, count: int = 3) -> dict[str, str]:
    """The held-out run: ``count`` findings of each check, all MEDIUM and CONFIRMED, labelled by what the user did.

    The dismissed check's ids sort first, so the order severity alone gives puts the findings the user never applied
    on top: the learned score has to beat that to be worth anything.
    """
    labels: dict[str, str] = {}
    with connect(db_path) as conn:
        for index in range(count):
            finding_id = f"F-{index:02d}"
            _insert_finding(
                conn, finding_id, HELD_RUN, check_id=DISMISSED_CHECK,
                file_path=f"src/held_d{index}.py", title=f"Held dismissed {index}",
            )
            labels[finding_id] = "DISMISS"
        for index in range(count):
            finding_id = f"F-{count + index:02d}"
            _insert_finding(
                conn, finding_id, HELD_RUN, check_id=APPLIED_CHECK,
                file_path=f"src/held_a{index}.py", title=f"Held applied {index}",
            )
            labels[finding_id] = "APPLY"
        conn.commit()
    return labels


def _listed(db_path: Path, run_id: str = HELD_RUN) -> list[dict[str, Any]]:
    """The findings of one run, in the order the listing gives them."""
    return list_project_findings(db_path, project_key=PROJECT_KEY, run_id=run_id)


def _rank_of(db_path: Path, finding_id: str, run_id: str = HELD_RUN) -> dict[str, Any]:
    """One listed finding's ``learned_rank``."""
    for row in _listed(db_path, run_id):
        if str(row["finding_id"]) == finding_id:
            return dict(row["learned_rank"])
    raise AssertionError(f"{finding_id} is not listed")


def _applied_in_top_k(order: list[str], labels: dict[str, str], k: int) -> int:
    """The metric: how many findings the user applied are in the first ``k`` of an order."""
    return sum(1 for finding_id in order[:k] if labels.get(finding_id) == "APPLY")


def _execution(conn: Any, exec_id: str) -> None:
    """One authorized execution, so a repair record's foreign keys hold."""
    approval_id = f"APPR-{exec_id}"
    conn.execute(
        """INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token, approved_finding_ids,
               base_commit, working_tree_hash, status, expires_at)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (approval_id, PROJECT_KEY, RUN, f"agya_{exec_id}", "[]", "abc", "th", "AUTHORIZED",
         "2027-01-01T00:00:00+00:00"),
    )
    conn.execute(
        """INSERT INTO execution_runs(exec_id, project_key, run_id, approval_id, status, base_commit,
               working_tree_hash)
           VALUES(?,?,?,?,?,?,?)""",
        (exec_id, PROJECT_KEY, RUN, approval_id, "COMPLETED", "abc", "th"),
    )


def _repair_row(
    conn: Any,
    *,
    exec_id: str,
    finding_id: str,
    status: str,
    writer: str | None,
    attempts: list[dict[str, Any]] | None = None,
) -> None:
    """One ``finding_repair_records`` row: a verified fix names its writer, a give-up names the model that tried."""
    conn.execute(
        """INSERT INTO finding_repair_records(exec_id, finding_id, status, attempts_json, final_writer)
           VALUES(?,?,?,?,?)""",
        (exec_id, finding_id, status, json.dumps(attempts or []), writer),
    )


def _repair_history(
    db_path: Path,
    *,
    check_id: str,
    writer: str,
    verified: int,
    failed: int,
    tag: str,
) -> None:
    """``verified`` verified fixes and ``failed`` give-ups of one writer on one check family."""
    with connect(db_path) as conn:
        exec_id = f"EXEC-{tag}"
        _execution(conn, exec_id)
        for index in range(verified):
            finding_id = f"R-{tag}-V-{index}"
            _insert_finding(conn, finding_id, RUN, check_id=check_id, file_path=f"src/{tag}_v{index}.py")
            _repair_row(conn, exec_id=exec_id, finding_id=finding_id, status="VERIFIED", writer=writer)
        for index in range(failed):
            finding_id = f"R-{tag}-F-{index}"
            _insert_finding(conn, finding_id, RUN, check_id=check_id, file_path=f"src/{tag}_f{index}.py")
            _repair_row(
                conn, exec_id=exec_id, finding_id=finding_id, status="ROLLED_BACK", writer=None,
                attempts=[{"attempt": 1, "model": writer, "outcome": "TESTS_FAILED", "reason": "red"}],
            )
        conn.commit()


def _routing_without_time(document: dict[str, Any]) -> dict[str, Any]:
    """A routing document without its timestamp, so two builds a moment apart compare equal."""
    return {key: value for key, value in document["routing"].items() if key != "generated_at"}


def _multi_writer_row(
    conn: Any,
    *,
    exec_id: str,
    finding_id: str,
    status: str,
    final_writer: str | None,
    models: list[str],
) -> None:
    """One repair row of a multi-candidate cycle: every model of ``models`` attempted it, in that order."""
    _insert_finding(conn, finding_id, RUN, check_id=APPLIED_CHECK, file_path=f"src/{finding_id.lower()}.py")
    _repair_row(
        conn,
        exec_id=exec_id,
        finding_id=finding_id,
        status=status,
        writer=final_writer,
        attempts=[
            {"attempt": index + 1, "model": model, "outcome": "TESTS_FAILED", "reason": "red"}
            for index, model in enumerate(models)
        ],
    )


def _repair_finding(finding_id: str = "F-REPAIR") -> dict[str, Any]:
    """The finding a repair worker is given: a MEDIUM agent E2 finding of the applied check."""
    return {
        "finding_id": finding_id,
        "fingerprint": f"fp-{finding_id.lower()}",
        "title": f"The defect {finding_id}",
        "category": "correctness",
        "check_id": APPLIED_CHECK,
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "evidence_class": "E2",
        "file_path": "src/app.py",
        "line_start": 4,
        "line_end": 5,
        "evidence": "except Exception: pass",
        "impact": "A failure is silently ignored.",
        "recommendation": "Log and re-raise.",
    }


class _OrderRecordingWorker(RepairWorker):
    """A worker whose model-facing and worktree-facing steps are faked, so the order it walks is what is asserted.

    ``_repair`` and ``_escalate`` are the real ones: the routing decision, the routing measurement and the candidate
    order they hand to the attempt cycle are what the tests read. The cycle itself, its checkpoint and its dispatch
    are the parts that need a worktree and a model, so they are replaced; nothing here starts a model or a container.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.walked: list[list[str]] = []
        self.escalation_walks: list[list[str]] = []

    def _cycle_context(self, finding: Mapping[str, Any]) -> Any:
        return SimpleNamespace(checkpoint=None, before_snapshot={}, manifest={}, allowed=[])

    def _run_cycle(
        self,
        finding: Mapping[str, Any],
        decision: Any,
        ranked: Any,
        attempts: list[dict[str, Any]],
        *,
        escalated: bool,
        context: Any,
        feedback: str | None,
    ) -> tuple[dict[str, Any] | None, str | None, dict[str, Any] | None]:
        self.walked.append(list(ranked))
        return {"status": "VERIFIED", "finding_id": str(finding["finding_id"]), "escalated": escalated}, None, None

    def _escalation_cycle(
        self,
        finding: Mapping[str, Any],
        decision: Any,
        attempts: list[dict[str, Any]],
        ranked: Any,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        self.escalation_walks.append(list(ranked))
        return None, None

    def _needs_escalation(
        self,
        finding: Mapping[str, Any],
        attempts: Any,
        *,
        review: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {"status": "NEEDS_ESCALATION", "finding_id": str(finding["finding_id"])}


# --- the ranking ------------------------------------------------------------------------------------------------


def test_the_ranking_orders_a_held_out_set_no_worse_than_severity_alone(tmp_path: Path) -> None:
    """The gate's metric: the APPLIED findings in the top-k, learned order against severity alone."""
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _history(db_path, check_id=DISMISSED_CHECK, dismissals=12, tag="dismissed")
    labels = _held_out(db_path)

    rows = _listed(db_path)
    learned = [str(row["finding_id"]) for row in rows]
    severity_alone = [str(row["finding_id"]) for row in sorted(rows, key=runtime_usage.finding_order_key)]

    assert _applied_in_top_k(learned, labels, 3) >= _applied_in_top_k(severity_alone, labels, 3)
    assert _applied_in_top_k(learned, labels, 3) == 3
    assert _applied_in_top_k(severity_alone, labels, 3) == 0
    # The project has twelve decisions for each check, so its own rate is what orders them.
    assert {row["learned_rank"]["basis"] for row in rows} == {learning.BASIS_PROJECT}


def test_every_listed_finding_carries_its_score_and_its_basis(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _held_out(db_path, count=1)

    known = _rank_of(db_path, "F-01")
    assert known["check_id"] == APPLIED_CHECK
    assert known["basis"] == learning.BASIS_PROJECT
    assert known["project_decisions"] == 12
    assert known["global_applies"] == 12
    assert known["score"] > known["prior"]
    assert known["min_project_decisions"] == learning.RANK_MIN_PROJECT_DECISIONS

    unknown = _rank_of(db_path, "F-00")
    assert unknown["check_id"] == DISMISSED_CHECK
    assert unknown["global_applies"] == 0
    assert unknown["basis"] == learning.BASIS_GLOBAL
    assert unknown["score"] == learning.DEFAULT_PRIOR


def test_the_global_prior_gives_way_to_the_project_rate_at_ten_decisions(tmp_path: Path) -> None:
    """Nine decisions keep the global prior; the tenth is the switch (ADR 0016 §5)."""
    db_path = _seed(tmp_path)
    # Another project applied the check every time, so the global prior is high.
    _history(db_path, check_id=APPLIED_CHECK, applies=20, tag="other", project_key=OTHER_PROJECT,
             run_id=OTHER_RUN)
    # This project dismissed it nine times: still under the switch.
    _history(db_path, check_id=APPLIED_CHECK, dismissals=9, tag="nine")
    with connect(db_path) as conn:
        _insert_finding(conn, "F-HELD", HELD_RUN, check_id=APPLIED_CHECK, file_path="src/held.py")
        conn.commit()

    before = _rank_of(db_path, "F-HELD")
    assert before["basis"] == learning.BASIS_GLOBAL
    assert before["project_decisions"] == 9
    assert before["score"] == pytest.approx(before["prior"], abs=1e-6)

    _history(db_path, check_id=APPLIED_CHECK, dismissals=1, tag="ten")
    after = _rank_of(db_path, "F-HELD")
    assert after["basis"] == learning.BASIS_PROJECT
    assert after["project_decisions"] == 10
    assert after["score"] < before["score"]


def test_the_smoothed_rate_is_the_formula_the_document_states() -> None:
    """``(applies + a·p) / (applies + dismissals + a)``, and the switch at ten decisions."""
    prior = learning.smoothed_rate(20, 0, learning.DEFAULT_PRIOR)
    assert prior == pytest.approx((20 + learning.RANK_PRIOR_ALPHA * learning.DEFAULT_PRIOR)
                                  / (20 + learning.RANK_PRIOR_ALPHA))

    under = learning.learned_rank(check_id=APPLIED_CHECK, project_applies=9, global_applies=20)
    assert under["basis"] == learning.BASIS_GLOBAL
    assert under["score"] == pytest.approx(prior, abs=1e-6)

    at = learning.learned_rank(check_id=APPLIED_CHECK, project_applies=10, global_applies=20)
    project_rate = learning.smoothed_rate(10, 0, prior)
    assert at["basis"] == learning.BASIS_PROJECT
    assert at["score"] == pytest.approx(learning.smoothed_rate(0, 0, project_rate), abs=1e-6)


def test_the_review_report_lists_the_defects_in_the_learned_order(tmp_path: Path) -> None:
    """The report reads the listing, so its defects follow the same order the score gives."""
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _history(db_path, check_id=DISMISSED_CHECK, dismissals=12, tag="dismissed")
    _held_out(db_path)

    report = generate_review_report(db_path, project_key=PROJECT_KEY, run_id=HELD_RUN)

    defects = report[report.index("## 2. Defects (E1-E3)"):report.index("## 3. Advisories (E4)")]
    positions = [
        defects.index(f"`{finding_id}`")
        for finding_id in ("F-03", "F-04", "F-05", "F-00", "F-01", "F-02")
    ]
    assert positions == sorted(positions)


def test_a_critical_finding_never_drops_below_its_band(tmp_path: Path) -> None:
    """The score orders inside a severity band and never across one."""
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _history(db_path, check_id=DISMISSED_CHECK, dismissals=12, tag="dismissed")
    with connect(db_path) as conn:
        _insert_finding(conn, "F-CRIT", HELD_RUN, check_id=DISMISSED_CHECK, severity="CRITICAL",
                        file_path="src/crit.py", title="A critical defect")
        _insert_finding(conn, "F-HIGH", HELD_RUN, check_id=APPLIED_CHECK, severity="HIGH",
                        file_path="src/high.py", title="A high defect")
        _insert_finding(conn, "F-MED", HELD_RUN, check_id=APPLIED_CHECK, severity="MEDIUM",
                        file_path="src/med.py", title="A medium defect")
        conn.commit()

    rows = _listed(db_path)
    assert [str(row["finding_id"]) for row in rows] == ["F-CRIT", "F-HIGH", "F-MED"]
    scores = {str(row["finding_id"]): row["learned_rank"]["score"] for row in rows}
    # The CRITICAL finding's history is the worst of the three, and it still comes first.
    assert scores["F-CRIT"] < scores["F-HIGH"]


def test_a_finding_with_runtime_signals_never_drops_below_its_band(tmp_path: Path) -> None:
    """A runtime signal is evidence, not a rank: it never lifts a finding over a more severe one."""
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _history(db_path, check_id=DISMISSED_CHECK, dismissals=12, tag="dismissed")
    with connect(db_path) as conn:
        _insert_finding(conn, "F-RUNTIME", HELD_RUN, check_id=DISMISSED_CHECK, severity="MEDIUM",
                        file_path="src/runtime.py", title="Seen in production")
        _insert_finding(conn, "F-LOW", HELD_RUN, check_id=APPLIED_CHECK, severity="LOW",
                        file_path="src/low.py", title="A low defect")
        conn.execute(
            """INSERT INTO runtime_signatures(project_key, signature_hash, template, level, count,
                   first_seen_at, last_seen_at, mapped_location)
               VALUES(?,?,?,?,?,?,?,?)""",
            (PROJECT_KEY, "sig-1", "boom", "ERROR", 3, "2026-12-01 10:00:00", "2026-12-02 10:00:00",
             "src/runtime.py:4"),
        )
        conn.commit()

    rows = _listed(db_path)
    assert [str(row["finding_id"]) for row in rows] == ["F-RUNTIME", "F-LOW"]
    runtime_row = next(row for row in rows if row["finding_id"] == "F-RUNTIME")
    low_row = next(row for row in rows if row["finding_id"] == "F-LOW")
    assert runtime_row["runtime_seen"]
    assert runtime_row["learned_rank"]["score"] < low_row["learned_rank"]["score"]


def test_the_runtime_boost_stays_a_tiebreaker_inside_the_band() -> None:
    """§3's boost is unchanged: it decides between two findings the score cannot separate."""
    rank = learning.learned_rank(check_id=APPLIED_CHECK, project_applies=12)
    plain = {"finding_id": "F-1", "severity": "MEDIUM", "confidence": "CONFIRMED", "learned_rank": rank}
    seen = {
        "finding_id": "F-2", "severity": "MEDIUM", "confidence": "CONFIRMED", "learned_rank": rank,
        "runtime_seen": {"count": 2, "last_seen_at": "2026-12-02 10:00:00", "signatures": 1},
    }
    assert sorted([plain, seen], key=learning.rank_order_key) == [seen, plain]


def test_a_legacy_check_is_never_learned(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _history(db_path, check_id="LEGACY", applies=12, tag="legacy")
    with connect(db_path) as conn:
        _insert_finding(conn, "F-LEGACY", HELD_RUN, check_id="LEGACY", file_path="src/legacy.py")
        conn.commit()

    rank = _rank_of(db_path, "F-LEGACY")
    assert rank["global_applies"] == 0
    assert rank["score"] == learning.DEFAULT_PRIOR


def test_only_the_learning_channels_count(tmp_path: Path) -> None:
    """The policy's own decisions are not a human's, so they never move a rank."""
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="policy", channel="policy")
    with connect(db_path) as conn:
        _insert_finding(conn, "F-HELD", HELD_RUN, check_id=APPLIED_CHECK, file_path="src/held.py")
        conn.commit()

    rank = _rank_of(db_path, "F-HELD")
    assert rank["global_applies"] == 0
    assert rank["score"] == learning.DEFAULT_PRIOR


def test_a_pattern_ranks_by_its_check_file_and_group(tmp_path: Path) -> None:
    """The score reads the finding's own pattern: the same check, the exact file and the similar-finding group.

    The history is twelve dismissals of the check in other files and three applies in one file with one title, so the
    project's own rate is what the pattern is smoothed toward. The held-out finding in that file, with a title the
    deterministic provider scores as the same group, reads the three applies; the same title in another file reads
    none, because a pattern is never a glob over many files.
    """
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, dismissals=12, tag="elsewhere")
    with connect(db_path) as conn:
        for index in range(3):
            finding_id = f"H-PATTERN-{index}"
            _insert_finding(
                conn, finding_id, RUN, check_id=APPLIED_CHECK, file_path="src/app.py",
                title="The retry helper swallows the exception",
            )
            _decide(conn, finding_id=finding_id, run_id=RUN, decision="APPLY")
        _insert_finding(
            conn, "F-PATTERN", HELD_RUN, check_id=APPLIED_CHECK, file_path="src/app.py",
            title="The retry helper swallows the exception silently",
        )
        _insert_finding(
            conn, "F-ELSEWHERE", HELD_RUN, check_id=APPLIED_CHECK, file_path="src/other.py",
            title="The retry helper swallows the exception silently",
        )
        conn.commit()

    pattern = _rank_of(db_path, "F-PATTERN")
    elsewhere = _rank_of(db_path, "F-ELSEWHERE")
    assert (pattern["applies"], pattern["dismissals"]) == (3, 0)
    assert (elsewhere["applies"], elsewhere["dismissals"]) == (0, 0)
    # Fifteen decisions for the check, so the project's own rate is the prior the pattern is smoothed toward.
    assert pattern["basis"] == learning.BASIS_PROJECT
    assert pattern["project_decisions"] == 15
    assert pattern["score"] > elsewhere["score"]


def test_a_pattern_reads_its_own_dismissals(tmp_path: Path) -> None:
    """Three dismissals of one check in one file are that pattern's; the same check in another file reads none."""
    db_path = _seed(tmp_path)
    # Twelve applies of the check elsewhere, so the project's own rate is the prior the pattern is smoothed toward.
    _history(db_path, check_id=DISMISSED_CHECK, applies=12, tag="applied")
    with connect(db_path) as conn:
        for index in range(3):
            finding_id = f"H-DISMISS-{index}"
            _insert_finding(
                conn, finding_id, RUN, check_id=DISMISSED_CHECK, file_path="src/legacy.py",
                title="The formatter drops the trailing newline",
            )
            _decide(conn, finding_id=finding_id, run_id=RUN, decision="DISMISS")
        _insert_finding(
            conn, "F-DISMISSED", HELD_RUN, check_id=DISMISSED_CHECK, file_path="src/legacy.py",
            title="The formatter drops the trailing newline",
        )
        _insert_finding(
            conn, "F-OTHER-FILE", HELD_RUN, check_id=DISMISSED_CHECK, file_path="src/other.py",
            title="The formatter drops the trailing newline",
        )
        conn.commit()

    dismissed = _rank_of(db_path, "F-DISMISSED")
    other = _rank_of(db_path, "F-OTHER-FILE")
    assert (dismissed["applies"], dismissed["dismissals"]) == (0, 3)
    assert (other["applies"], other["dismissals"]) == (0, 0)
    assert dismissed["basis"] == learning.BASIS_PROJECT
    assert dismissed["score"] < other["score"]


# --- the routing ------------------------------------------------------------------------------------------------


def test_the_routing_order_follows_the_aggregated_success(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="good")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:other", verified=1, failed=5, tag="bad")

    document = learning.routing_document(db_path, now=NOW)
    pairs = {(one["check_family"], one["writer"]): one for one in document["pairs"]}
    good = pairs[(APPLIED_CHECK, "vibe:glm-5-3")]
    bad = pairs[(APPLIED_CHECK, "vibe:other")]
    assert (good["samples"], good["verified"], good["measured"]) == (6, 5, True)
    assert (bad["samples"], bad["verified"], bad["measured"]) == (6, 1, True)
    assert good["success_rate"] > bad["success_rate"]
    assert document["min_samples"] == learning.MIN_ROUTING_SAMPLES
    assert document["measured_count"] == 2

    order = learning.routing_preference(["vibe:other", "vibe:glm-5-3"], APPLIED_CHECK, document["pairs"])
    assert order == ["vibe:glm-5-3", "vibe:other"]


def test_a_pair_under_five_samples_keeps_its_original_order(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=4, failed=0, tag="few")

    document = learning.routing_document(db_path, now=NOW)
    pair = next(one for one in document["pairs"] if one["writer"] == "vibe:glm-5-3")
    assert pair["samples"] == 4
    assert pair["measured"] is False
    assert document["measured_count"] == 0
    assert learning.routing_preference(
        ["vibe:other", "vibe:glm-5-3"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:other", "vibe:glm-5-3"]


def test_a_tie_keeps_the_routing_order(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="one")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:other", verified=5, failed=1, tag="two")

    document = learning.routing_document(db_path, now=NOW)
    candidates = ["vibe:other", "vibe:glm-5-3"]
    assert learning.routing_preference(candidates, APPLIED_CHECK, document["pairs"]) == candidates


def test_no_repair_candidate_is_removed(tmp_path: Path) -> None:
    """A measurement, not a ban: the same candidates, reordered."""
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="good")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:other", verified=1, failed=5, tag="bad")

    document = learning.routing_document(db_path, now=NOW)
    candidates = ["vibe:other", "vibe:glm-5-3", "agy:gemini-4-hydrogen-high"]
    order = learning.routing_preference(candidates, APPLIED_CHECK, document["pairs"])
    assert sorted(order) == sorted(candidates)
    assert len(order) == len(candidates)


def test_a_family_without_a_measurement_keeps_the_routing_order(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="good")

    document = learning.routing_document(db_path, now=NOW)
    candidates = ["vibe:other", "vibe:glm-5-3"]
    assert learning.routing_preference(candidates, DISMISSED_CHECK, document["pairs"]) == candidates
    assert learning.routing_preference(candidates, None, document["pairs"]) == candidates


def test_the_repair_worker_orders_its_candidates_by_the_measurement(tmp_path: Path) -> None:
    """The repair loop reads the same builder: the candidates it walks are the reordered ones."""
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="good")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:other", verified=1, failed=5, tag="bad")
    worker = RepairWorker(
        db_path,
        run_id=RUN,
        exec_id="EXEC-1",
        worktree=tmp_path / "worktree",
        settings=SimpleNamespace(),
    )

    order = worker._routing_preference({"check_id": APPLIED_CHECK}, ["vibe:other", "vibe:glm-5-3"])
    assert order == ["vibe:glm-5-3", "vibe:other"]
    # The table is read once per worker, so a long execution does not re-aggregate it for every finding.
    assert worker._routing_pairs is not None


def test_every_writer_that_attempted_a_repair_gets_a_sample(tmp_path: Path) -> None:
    """A row where the first candidate exhausted its attempts is a failure sample of that candidate (ADR 0016 §5).

    Five rows the first candidate fixed alone give it a 100% rate; five rows where it exhausted its ``max_attempts``
    and the fallback fixed the finding must charge it with five failures, or it would keep that 100% rate forever and
    the better fallback could never overtake it.
    """
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _execution(conn, "EXEC-MULTI")
        for index in range(5):
            finding_id = f"R-MULTI-SOLO-{index}"
            _insert_finding(conn, finding_id, RUN, check_id=APPLIED_CHECK, file_path=f"src/solo{index}.py")
            _repair_row(
                conn, exec_id="EXEC-MULTI", finding_id=finding_id, status="VERIFIED", writer="vibe:first",
                attempts=[{"attempt": 1, "model": "vibe:first", "outcome": "VERIFIED", "reason": ""}],
            )
        for index in range(5):
            _multi_writer_row(
                conn, exec_id="EXEC-MULTI", finding_id=f"R-MULTI-FALLBACK-{index}", status="VERIFIED",
                final_writer="vibe:fallback", models=["vibe:first", "vibe:first", "vibe:fallback"],
            )
        conn.commit()

    document = learning.routing_document(db_path, now=NOW)
    pairs = {(one["check_family"], one["writer"]): one for one in document["pairs"]}
    first = pairs[(APPLIED_CHECK, "vibe:first")]
    fallback = pairs[(APPLIED_CHECK, "vibe:fallback")]
    assert (first["samples"], first["verified"]) == (10, 5)
    assert (fallback["samples"], fallback["verified"]) == (5, 5)
    assert first["success_rate"] == 0.5
    assert fallback["success_rate"] == 1.0
    # The fallback that actually fixed the findings overtakes the candidate that used to keep a 1.0 rate forever.
    assert learning.routing_preference(
        ["vibe:first", "vibe:fallback"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:fallback", "vibe:first"]


def test_a_give_up_row_is_a_failure_sample_of_every_writer_that_tried(tmp_path: Path) -> None:
    """A row that gave up has no final writer: every model of its attempts is a failure sample of its own."""
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _execution(conn, "EXEC-GIVEUP")
        for index in range(5):
            _multi_writer_row(
                conn, exec_id="EXEC-GIVEUP", finding_id=f"R-GIVEUP-{index}", status="ROLLED_BACK",
                final_writer=None, models=["vibe:first", "vibe:second"],
            )
        conn.commit()

    document = learning.routing_document(db_path, now=NOW)
    pairs = {(one["check_family"], one["writer"]): one for one in document["pairs"]}
    for writer in ("vibe:first", "vibe:second"):
        pair = pairs[(APPLIED_CHECK, writer)]
        assert (pair["samples"], pair["verified"], pair["success_rate"]) == (5, 0, 0.0)
        assert pair["measured"] is True


def test_a_measured_zero_never_jumps_ahead_of_an_unmeasured_candidate(tmp_path: Path) -> None:
    """A 0% pair keeps its place behind an unmeasured one, exactly as ``category_preference`` treats a 0.0 recall."""
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:zero", verified=0, failed=5, tag="zero")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:good", verified=5, failed=0, tag="good")

    document = learning.routing_document(db_path, now=NOW)
    pairs = {(one["check_family"], one["writer"]): one for one in document["pairs"]}
    assert pairs[(APPLIED_CHECK, "vibe:zero")]["success_rate"] == 0.0
    assert pairs[(APPLIED_CHECK, "vibe:zero")]["measured"] is True

    # The unmeasured candidate keeps its place ahead of the 0% one, whichever order the routing decision gave them.
    assert learning.routing_preference(
        ["vibe:unmeasured", "vibe:zero"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:unmeasured", "vibe:zero"]
    assert learning.routing_preference(
        ["vibe:zero", "vibe:unmeasured"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:zero", "vibe:unmeasured"]
    # A positive measured rate still moves ahead of both.
    assert learning.routing_preference(
        ["vibe:unmeasured", "vibe:zero", "vibe:good"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:good", "vibe:unmeasured", "vibe:zero"]


def test_writer_refs_are_compared_without_case(tmp_path: Path) -> None:
    """A repair record keeps the writer's raw casing; the routing decision lowercases its refs (ADR 0016 §5)."""
    db_path = _seed(tmp_path)
    # Three verified fixes name the writer in ``final_writer``, two give-ups name it in ``attempts_json``.
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="Vibe:GLM-5-3", verified=3, failed=2, tag="upper")
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=2, failed=0, tag="lower")

    document = learning.routing_document(db_path, now=NOW)
    pairs = {(one["check_family"], one["writer"]): one for one in document["pairs"]}
    assert list(pairs) == [(APPLIED_CHECK, "vibe:glm-5-3")]
    pair = pairs[(APPLIED_CHECK, "vibe:glm-5-3")]
    assert (pair["samples"], pair["verified"], pair["measured"]) == (7, 5, True)
    # The lowercased candidate and the mixed-case one both match the pair and move ahead of the unmeasured one.
    assert learning.routing_preference(
        ["vibe:other", "vibe:glm-5-3"], APPLIED_CHECK, document["pairs"]
    ) == ["vibe:glm-5-3", "vibe:other"]
    assert learning.routing_preference(
        ["vibe:other", "Vibe:GLM-5-3"], APPLIED_CHECK, document["pairs"]
    ) == ["Vibe:GLM-5-3", "vibe:other"]


def test_two_checks_of_one_family_share_their_routing_history(tmp_path: Path) -> None:
    """``INFRA-CI-SECURITY`` and ``INFRA-CI-OTHER`` are both ``INFRA-CI``: one pair, five samples."""
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id="INFRA-CI-SECURITY", writer="vibe:glm-5-3", verified=3, failed=0, tag="sec")
    _repair_history(db_path, check_id="INFRA-CI-OTHER", writer="vibe:glm-5-3", verified=2, failed=0, tag="other")

    document = learning.routing_document(db_path, now=NOW)
    assert document["families"] == ["INFRA-CI"]
    assert document["count"] == 1
    pair = document["pairs"][0]
    assert pair["check_family"] == "INFRA-CI"
    assert (pair["samples"], pair["verified"], pair["measured"]) == (5, 5, True)
    assert learning.routing_preference(
        ["vibe:other", "vibe:glm-5-3"], "INFRA-CI", document["pairs"]
    ) == ["vibe:glm-5-3", "vibe:other"]


def test_the_repair_loop_walks_the_measured_order(tmp_path: Path) -> None:
    """``_repair`` hands the attempt cycle the reordered candidates, not the routing decision's order."""
    db_path = _seed(tmp_path)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, [("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
                           ("vibe:glm-5-3", "glm", "glm-5-3")])
    # The STANDARD tier's second candidate is the one with a measured success; the first has none.
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=0, tag="measured")
    worker = _OrderRecordingWorker(
        db_path,
        run_id=RUN,
        exec_id="EXEC-1",
        worktree=tmp_path / "worktree",
        settings=RepairSettings(),
        project_key=PROJECT_KEY,
    )

    result = worker._repair(_repair_finding())

    assert result["status"] == "VERIFIED"
    assert worker.walked == [["vibe:glm-5-3", "agy:gemini-4-hydrogen-high"]]


def test_an_escalation_worker_walks_the_measured_escalation_order(tmp_path: Path) -> None:
    """``_repair`` of an escalation worker walks the advisor's models in the measured order too."""
    db_path = _seed(tmp_path)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(
        db_path,
        [("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen")],
        escalation=[("claude:opus", "claude", "opus"), ("claude:sonnet", "claude", "sonnet")],
    )
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="claude:sonnet", verified=5, failed=0, tag="sonnet")
    worker = _OrderRecordingWorker(
        db_path,
        run_id=RUN,
        exec_id="EXEC-1",
        worktree=tmp_path / "worktree",
        settings=RepairSettings(),
        project_key=PROJECT_KEY,
        escalation=True,
    )

    result = worker._repair(_repair_finding())

    assert result["status"] == "VERIFIED"
    assert worker.walked == [["claude:sonnet", "claude:opus"]]


def test_the_escalation_walk_is_ordered_by_the_measurement(tmp_path: Path) -> None:
    """``_escalate`` applies the same routing preference to the advisor's models (ADR 0016 §5)."""
    db_path = _seed(tmp_path)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(
        db_path,
        [("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen")],
        escalation=[("claude:opus", "claude", "opus"), ("claude:sonnet", "claude", "sonnet")],
    )
    # The snapshot lists opus first; sonnet is the one with a measured success.
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="claude:sonnet", verified=5, failed=0, tag="sonnet")
    worker = _OrderRecordingWorker(
        db_path,
        run_id=RUN,
        exec_id="EXEC-1",
        worktree=tmp_path / "worktree",
        settings=RepairSettings(escalate="auto"),
        project_key=PROJECT_KEY,
    )
    decision = route_model(ModelRoutingRequest(task_type=TaskType.REPAIR, severity="MEDIUM"), db_path=db_path)

    result = worker._escalate(_repair_finding(), [], decision=decision)

    assert result["status"] == "NEEDS_ESCALATION"
    assert worker.escalation_walks == [["claude:sonnet", "claude:opus"]]


def test_the_pinned_escalation_fallback_follows_the_reordered_walk(tmp_path: Path) -> None:
    """A candidate that already exhausted its attempts is never re-exposed by the snapshot's static order."""
    db_path = _seed(tmp_path)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(
        db_path,
        [("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen")],
        escalation=[("claude:opus", "claude", "opus"), ("claude:sonnet", "claude", "sonnet")],
    )
    decision = route_model(ModelRoutingRequest(task_type=TaskType.REPAIR, severity="MEDIUM"), db_path=db_path)
    candidates = escalation_candidates(db_path)
    assert [candidate.ref for candidate in candidates] == ["claude:opus", "claude:sonnet"]

    # The measured walk is [sonnet, opus]: the first attempt is pinned to sonnet, the second to opus.
    reordered = ["claude:sonnet", "claude:opus"]
    first = pin_decision(decision, reordered, "claude:sonnet")
    assert [candidate.ref for candidate in pinned_escalation_candidates(candidates, first)] == [
        "claude:sonnet", "claude:opus"
    ]
    second = pin_decision(decision, reordered, "claude:opus")
    assert [candidate.ref for candidate in pinned_escalation_candidates(candidates, second)] == ["claude:opus"]


# --- the read surfaces ------------------------------------------------------------------------------------------


def test_one_builder_for_the_cli_the_mcp_and_the_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`learning rules`, `agimaestro_learning_rules` and `GET /learning/rules` carry one routing table."""
    db_path = _seed(tmp_path)
    _repair_history(db_path, check_id=APPLIED_CHECK, writer="vibe:glm-5-3", verified=5, failed=1, tag="good")

    direct = learning.rules_document(db_path, now=NOW)
    mcp = AuditorMCPDispatcher(db_path).call_tool("agimaestro_learning_rules", {})
    api = EngineApi.learning_rules_document(SimpleNamespace(db_path=db_path), project_key=None)

    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "learning", "rules", "--json"])
    cli.main()
    printed = json.loads(capsys.readouterr().out)

    assert direct["routing"]["pairs"]
    assert direct["routing"]["min_samples"] == learning.MIN_ROUTING_SAMPLES
    for document in (mcp, api, printed):
        assert _routing_without_time(document) == _routing_without_time(direct)


def test_the_mcp_and_the_api_listings_carry_the_learned_rank(tmp_path: Path) -> None:
    """`agimaestro_list_findings` and `GET /api/v1/findings` expose the same ``learned_rank`` in the same order.

    The API's document is the MCP answer, so the route is called on a stand-in for the listener (the same way the
    ``learning rules`` test calls its document): no socket is bound and no Engine is started.
    """
    db_path = _seed(tmp_path)
    _history(db_path, check_id=APPLIED_CHECK, applies=12, tag="applied")
    _history(db_path, check_id=DISMISSED_CHECK, dismissals=12, tag="dismissed")
    _held_out(db_path)

    listed = _listed(db_path)
    expected = [str(row["finding_id"]) for row in listed]
    # The applied check's findings come first: the score orders them inside their severity band.
    assert expected[:3] == ["F-03", "F-04", "F-05"]
    mcp = AuditorMCPDispatcher(db_path).call_tool(
        "agimaestro_list_findings", {"project_key": PROJECT_KEY, "run_id": HELD_RUN}
    )
    api = EngineApi.findings_document(
        SimpleNamespace(
            db_path=db_path,
            _run_row=lambda run_id: {"run_id": run_id, "project_key": PROJECT_KEY},
            dispatcher=AuditorMCPDispatcher(db_path),
        ),
        HELD_RUN,
    )

    for document in (mcp, api):
        assert [str(row["finding_id"]) for row in document["findings"]] == expected
        assert [row["learned_rank"] for row in document["findings"]] == [
            row["learned_rank"] for row in listed
        ]
        assert all(row["learned_rank"]["basis"] == learning.BASIS_PROJECT for row in document["findings"])


def test_the_documented_example_is_the_score_the_code_computes() -> None:
    """The ``learned_rank`` example of ``docs/learning.md`` is the formula's answer, digit for digit."""
    document = (Path(__file__).resolve().parent.parent / "docs" / "learning.md").read_text(encoding="utf-8")
    section = document[document.index("**What the user sees.**"):]
    opening = section.index("```json") + len("```json")
    example = json.loads(section[opening:section.index("```", opening)])

    assert example == learning.learned_rank(check_id="BUG-LOGIC", project_applies=12, global_applies=12)
    assert example["score"] == 0.956747
