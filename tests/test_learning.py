"""Learning from decisions: the channel, the rules and the automatic suppression (ADR 0016 §5).

The tests replay a synthetic decision history deterministically: a pattern dismissed three times over two runs is
suppressed on the next run, three dismissals in one run are not, one APPLY stops it, the advisor's, the policy's and
an unknown channel's decisions never count, ``undo`` reopens at once and tombstones the pattern, a code change
reopens, a rule expires, every protected class is never suppressed, and the switch turns the whole thing off.

Nothing here starts a model, a tool binary, a container or an agent CLI: the similarity provider is the deterministic
one, the repository is a throw-away directory under ``tmp_path``, and the configuration is the test's own (the
machine's ``config.toml`` is never read).
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, learning, maintenance, similarity  # noqa: E402
from agi_maestro.cli_exit import NeedsHuman, Usage  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    ALLOWED_LIFECYCLES,
    SCHEMA_VERSION,
    connect,
    initialize,
    save_decisions,
    schema_version,
)
from agi_maestro.engine.api import EngineApi  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.review import generate_review_report, list_project_findings  # noqa: E402
from agi_maestro.sarif import build_sarif  # noqa: E402

PROJECT_KEY = "svc"
RUN1 = "RUN-LEARN-1"
RUN2 = "RUN-LEARN-2"
RUN3 = "RUN-LEARN-3"
RUN4 = "RUN-LEARN-4"
CHECK = "BUG-LOGIC"
FILE = "src/app.py"
TITLE = "The retry loop swallows the exception"
# A fixed clock, so a rule's expiry is a fact of the test and never of the day it runs on.
NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
# The statuses `ux_active_audit_per_project` counts as active: only one run of a project may hold one.
_ACTIVE_RUN_STATUSES: tuple[str, ...] = (
    "PREFLIGHT", "PRIMARY_AUDIT_RUNNING", "DISPATCHED", "ANALYZING",
    "VERIFICATION_PENDING", "VERIFICATION_DISPATCHING", "VERIFICATION_RUNNING",
    "EVIDENCE_VALIDATION", "READY_FOR_REVIEW", "PENDING_APPROVAL",
)


# --- fixtures ---------------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_real_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reads the machine's ``config.toml``: the ``[learning]`` section is the test's own."""
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})


def _seed(tmp_path: Path) -> tuple[Path, Path]:
    """A throw-away database with one project, four runs and the repository the findings cite."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "app.py").write_text(
        "def retry(fn):\n"
        "    try:\n"
        "        return fn()\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, ?)",
            (PROJECT_KEY, "Service", str(repo), "agy-learn"),
        )
        for run_id in (RUN1, RUN2, RUN3, RUN4):
            _add_run(conn, run_id)
        conn.commit()
    return db_path, repo


def _add_run(conn: Any, run_id: str, status: str = "ANALYZING") -> None:
    """One run; an earlier active run of the project is finished first (one active run per project)."""
    if status in _ACTIVE_RUN_STATUSES:
        conn.execute(
            f"""UPDATE audit_runs SET status='COMPLETED'
                 WHERE project_key=? AND status IN ({', '.join('?' for _ in _ACTIVE_RUN_STATUSES)})""",
            (PROJECT_KEY, *_ACTIVE_RUN_STATUSES),
        )
    conn.execute(
        """INSERT INTO audit_runs(run_id, project_key, trigger_source, status, primary_model,
               primary_model_attestation) VALUES(?,?,?,?,?,?)""",
        (run_id, PROJECT_KEY, "manual", status, "gemini-4-hydrogen-high", "RUNTIME_ATTESTED"),
    )


def _insert_finding(conn: Any, finding_id: str, run_id: str, **overrides: Any) -> None:
    """One canonical finding of a run, with the fields a pattern and a suppression read."""
    values: dict[str, Any] = {
        "finding_id": finding_id,
        "project_key": PROJECT_KEY,
        "run_id": run_id,
        "fingerprint": f"fp-{finding_id}",
        "title": TITLE,
        "category": "correctness",
        "check_id": CHECK,
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "file_path": FILE,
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
    channel: str,
    created_at: str = "2026-12-01 10:00:00",
) -> None:
    """One decision of the synthetic history, with the channel the server would have set."""
    conn.execute(
        """INSERT INTO decisions(finding_id, run_id, decision, actor, channel, superseded, created_at)
           VALUES(?, ?, ?, 'user', ?, 0, ?)""",
        (finding_id, run_id, decision, channel, created_at),
    )


def _learn(db_path: Path, run_id: str, **kwargs: Any) -> dict[str, Any]:
    """Replay the decision history and apply the rules to one run, in one transaction.

    ``config`` is the switch's own argument and reaches only ``apply_rules``; ``now`` and ``provider`` reach both.
    The event log is the throw-away one under the database's own directory, never the machine's.
    """
    config = kwargs.pop("config", None)
    kwargs.setdefault("jsonl_path", db_path.parent.parent / "logs" / "audit-events.jsonl")
    with connect(db_path) as conn:
        learned = learning.learn_from_decisions(conn, project_key=PROJECT_KEY, **kwargs)
        applied = learning.apply_rules(
            conn, project_key=PROJECT_KEY, audit_run_id=run_id, config=config, **kwargs
        )
        conn.commit()
    return {"learned": learned, "applied": applied}


def _finding(db_path: Path, finding_id: str) -> dict[str, Any]:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    assert row is not None
    return dict(row)


def _rules(db_path: Path) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM learning_rules ORDER BY rule_id")]


def _http_call(server: Any, method: str, path: str, token: str, *, body: bytes | None = None) -> tuple[int, Any]:
    """One request to the Engine's local API, with the token in its header and the Host it expects."""
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        headers = {"Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8")) if raw else None
    finally:
        connection.close()


def _dismiss_three_over_two_runs(db_path: Path, *, channel: str = "terminal") -> None:
    """The history the rule is decided by: two dismissals in run 1 and one in run 2."""
    with connect(db_path) as conn:
        _insert_finding(conn, "F-1", RUN1)
        _insert_finding(conn, "F-2", RUN1)
        _insert_finding(conn, "F-3", RUN2)
        _decide(conn, finding_id="F-1", run_id=RUN1, decision="DISMISS", channel=channel)
        _decide(conn, finding_id="F-2", run_id=RUN1, decision="DISMISS", channel=channel)
        _decide(conn, finding_id="F-3", run_id=RUN2, decision="DISMISS", channel=channel)
        conn.commit()


# --- the rule ---------------------------------------------------------------------------------------------------


def test_a_pattern_dismissed_three_times_over_two_runs_is_suppressed_on_the_next_run(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    result = _learn(db_path, RUN3, now=NOW)

    assert result["learned"]["created"], "the first dismissal creates the pattern"
    rules = _rules(db_path)
    assert len(rules) == 1
    rule = rules[0]
    assert rule["check_id"] == CHECK and rule["file_path"] == FILE
    assert rule["dismissals"] == 3 and rule["runs"] == 2 and rule["applies"] == 0
    assert rule["group_id"].startswith("GRP-")
    assert rule["state"] == learning.RULE_STATE_ACTIVE

    suppressed = _finding(db_path, "F-4")
    assert suppressed["lifecycle"] == "SUPPRESSED"
    assert suppressed["suppression_rule_id"] == rule["rule_id"]
    assert int(suppressed["execution_eligible"]) == 0
    assert result["applied"]["count"] == 1
    with connect(db_path) as conn:
        history = conn.execute(
            "SELECT reason, to_lifecycle FROM finding_history WHERE finding_id='F-4'"
        ).fetchall()
    assert any(
        row["to_lifecycle"] == "SUPPRESSED" and rule["rule_id"] in str(row["reason"]) for row in history
    )


def test_the_suppressed_finding_is_in_the_reports_suppressed_section(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)

    report = generate_review_report(db_path, project_key=PROJECT_KEY, run_id=RUN3)

    assert "## 7. Suppressed by a Learning Rule" in report
    section = report[report.index("## 7. Suppressed by a Learning Rule"):]
    assert "F-4" in section
    assert "agimaestro learning undo" in section
    # It is not a defect: the defects section does not list it.
    defects = report[report.index("## 2. Defects (E1-E3)"):report.index("## 3. Advisories (E4)")]
    assert "F-4" not in defects


def test_three_dismissals_in_one_run_do_not_suppress(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        for index in (1, 2, 3):
            _insert_finding(conn, f"F-{index}", RUN1)
            _decide(conn, finding_id=f"F-{index}", run_id=RUN1, decision="DISMISS", channel="terminal")
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    _learn(db_path, RUN3, now=NOW)

    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["dismissals"] == 3 and rules[0]["runs"] == 1
    assert not learning.rule_is_active(rules[0], now=NOW)
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


def test_one_apply_prevents_the_suppression(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-5", RUN2)
        _decide(conn, finding_id="F-5", run_id=RUN2, decision="APPLY", channel="terminal")
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    _learn(db_path, RUN3, now=NOW)

    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["applies"] == 1
    assert not learning.rule_is_active(rules[0], now=NOW)
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


def test_an_apply_before_the_first_dismissal_still_stops_the_rule(tmp_path: Path) -> None:
    """The replay counts a pattern's decisions before it decides, so an APPLY that comes first is never dropped."""
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-1", RUN1)
        _insert_finding(conn, "F-2", RUN1)
        _insert_finding(conn, "F-3", RUN2)
        # The APPLY is the oldest decision of the pattern: it precedes every dismissal.
        _decide(
            conn, finding_id="F-1", run_id=RUN1, decision="APPLY", channel="terminal",
            created_at="2026-11-30 09:00:00",
        )
        _decide(
            conn, finding_id="F-1", run_id=RUN1, decision="DISMISS", channel="terminal",
            created_at="2026-12-01 10:00:00",
        )
        _decide(
            conn, finding_id="F-2", run_id=RUN1, decision="DISMISS", channel="terminal",
            created_at="2026-12-01 11:00:00",
        )
        _decide(
            conn, finding_id="F-3", run_id=RUN2, decision="DISMISS", channel="terminal",
            created_at="2026-12-02 10:00:00",
        )
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    first = _learn(db_path, RUN3, now=NOW)

    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["dismissals"] == 3 and rules[0]["runs"] == 2 and rules[0]["applies"] == 1
    assert not learning.rule_is_active(rules[0], now=NOW)
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"
    assert first["applied"]["count"] == 0

    # A second replay gives the same counters: the pass is idempotent, and the APPLY is not counted twice.
    second = _learn(db_path, RUN3, now=NOW)
    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["dismissals"] == 3 and rules[0]["runs"] == 2 and rules[0]["applies"] == 1
    assert second["learned"]["created"] == []
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


@pytest.mark.parametrize("channel", ["advisor", "policy", "unknown"])
def test_advisor_policy_and_unknown_channels_do_not_count(tmp_path: Path, channel: str) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path, channel=channel)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    _learn(db_path, RUN3, now=NOW)

    assert _rules(db_path) == []
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


def test_a_legacy_check_is_never_learned(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        for index, run_id in ((1, RUN1), (2, RUN1), (3, RUN2)):
            _insert_finding(conn, f"F-{index}", run_id, check_id="LEGACY-UNVERIFIED")
            _decide(conn, finding_id=f"F-{index}", run_id=run_id, decision="DISMISS", channel="terminal")
        _insert_finding(conn, "F-4", RUN3, check_id="LEGACY-UNVERIFIED")
        conn.commit()

    result = _learn(db_path, RUN3, now=NOW)

    assert _rules(db_path) == []
    assert any("LEGACY" in str(one["reason"]) for one in result["learned"]["ignored"])
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


def test_a_rule_expires_after_ninety_days_without_a_new_dismissal(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    rule = _rules(db_path)[0]
    assert learning.rule_is_active(rule, now=NOW)

    later = NOW + timedelta(days=learning.RULE_EXPIRY_DAYS + 1)
    assert learning.rule_is_expired(rule, now=later)
    assert not learning.rule_is_active(rule, now=later)

    with connect(db_path) as conn:
        _insert_finding(conn, "F-6", RUN4)
        conn.commit()
    result = _learn(db_path, RUN4, now=later)
    assert result["applied"]["count"] == 0
    assert _finding(db_path, "F-6")["lifecycle"] == "OPEN"


def test_undo_reopens_at_once_and_the_same_dismissals_never_learn_it_again(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    rule_id = _rules(db_path)[0]["rule_id"]
    assert _finding(db_path, "F-4")["lifecycle"] == "SUPPRESSED"

    undone = learning.undo_rule(
        db_path, rule_id, now=NOW, jsonl_path=tmp_path / "logs" / "audit-events.jsonl"
    )

    assert undone["state"] == learning.RULE_STATE_UNDONE
    assert undone["reopened"] == ["F-4"]
    reopened = _finding(db_path, "F-4")
    assert reopened["lifecycle"] == "OPEN"
    assert reopened["suppression_rule_id"] is None
    assert int(reopened["execution_eligible"]) == 1
    with connect(db_path) as conn:
        reasons = [
            str(row["reason"])
            for row in conn.execute(
                "SELECT reason FROM finding_history WHERE finding_id='F-4' ORDER BY history_id"
            ).fetchall()
        ]
        tombstones = conn.execute("SELECT * FROM learning_tombstones").fetchall()
    assert any("LEARNING_RULE_UNDONE" in reason for reason in reasons)
    assert len(tombstones) == 1 and tombstones[0]["rule_id"] == rule_id

    # The same dismissals never learn it again: the replay finds the tombstone and counts nothing.
    with connect(db_path) as conn:
        _insert_finding(conn, "F-6", RUN4)
        conn.commit()
    result = _learn(db_path, RUN4, now=NOW)
    assert result["learned"]["created"] == []
    assert _rules(db_path)[0]["dismissals"] == 0
    assert _finding(db_path, "F-6")["lifecycle"] == "OPEN"


def test_a_code_change_reopens_a_suppressed_finding(tmp_path: Path) -> None:
    """The canonical promotion reopens a SUPPRESSED finding by the same rule as a manual dismissal."""
    from test_db import _seed_project_and_run, _verify_and_finalize

    db_path = tmp_path / "auditor.db"
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "service.py"
    target.write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")
    _seed_project_and_run(db_path, repo, "RUN-1")
    finding = {
        "finding_id": "F-001",
        "fingerprint": "fp-service-compute-overflow",
        "title": "Unbounded integer operation",
        "category": "V3",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "file_path": "service.py",
        "symbol": "compute",
        "line_start": 1,
        "line_end": 2,
        "evidence": "return x + 1",
        "impact": "Downstream overflow",
        "recommendation": "Validate bounds on x",
    }
    from agi_maestro.db import ingest_findings

    stats1 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-1", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-1", repo_path=repo,
    )
    _verify_and_finalize(db_path, "RUN-1", stats1["verification_run_id"], [finding], conv_id="conv-v-1")
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE findings SET lifecycle='SUPPRESSED', suppression_rule_id='LRULE-TEST', "
            "execution_eligible=0 WHERE finding_id='F-001'"
        )
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-1'")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-2', 'demo', 'DISPATCHED')")
        conn.commit()

    # No code change: the finding stays suppressed.
    stats2 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-2", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-2", repo_path=repo,
    )
    fin2 = _verify_and_finalize(db_path, "RUN-2", stats2["verification_run_id"], [finding], conv_id="conv-v-2")
    assert fin2["stats"]["suppressed_suppressed"] == 1
    assert _finding(db_path, "F-001")["lifecycle"] == "SUPPRESSED"

    # A material change of the code at the location reopens it.
    target.write_text("def compute(x):\n    return (x * 999999) / 0\n", encoding="utf-8")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-2'")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-3', 'demo', 'DISPATCHED')")
        conn.commit()
    stats3 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-3", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-3", repo_path=repo,
    )
    fin3 = _verify_and_finalize(
        db_path, "RUN-3", stats3["verification_run_id"], [finding], conv_id="conv-v-3",
        excerpt_override="return (x * 999999) / 0",
    )
    assert fin3["stats"]["reopened_suppressed"] == 1
    reopened = _finding(db_path, "F-001")
    assert reopened["lifecycle"] == "OPEN"
    assert reopened["suppression_rule_id"] is None
    with connect(db_path) as conn:
        reasons = [
            str(row["reason"])
            for row in conn.execute(
                "SELECT reason FROM finding_history WHERE finding_id='F-001' ORDER BY history_id"
            ).fetchall()
        ]
    assert "SUPPRESSED_REOPENED_MATERIAL_CHANGE" in reasons


def test_a_material_change_with_an_active_rule_leaves_the_finding_open(tmp_path: Path) -> None:
    """A finding reopened by a material change is not re-suppressed by the rule in the same finalization.

    The rule is a real one: the three dismissals over two runs are in the decision history, so the replay of the same
    finalization creates it and `apply_rules` would match the reopened finding without the exclusion.
    """
    from agi_maestro.db import ingest_findings
    from test_db import _seed_project_and_run, _verify_and_finalize

    db_path = tmp_path / "auditor.db"
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "service.py"
    target.write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")
    _seed_project_and_run(db_path, repo, "RUN-1")
    finding = {
        "finding_id": "F-001",
        "fingerprint": "fp-service-compute-overflow",
        "title": "Unbounded integer operation",
        # A catalog check: learning never counts a LEGACY-* check (ADR 0016 §5).
        "check_id": "BUG-LOGIC",
        "category": "V3",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "file_path": "service.py",
        "symbol": "compute",
        "line_start": 1,
        "line_end": 2,
        "evidence": "return x + 1",
        "impact": "Downstream overflow",
        "recommendation": "Validate bounds on x",
    }
    stats1 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-1", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-1", repo_path=repo,
    )
    _verify_and_finalize(db_path, "RUN-1", stats1["verification_run_id"], [finding], conv_id="conv-v-1")
    # The history that makes the rule active: three dismissals over two runs, on the finding's own pattern. The
    # stamps are relative to today, so the rule is never expired by the day the test runs on.
    today = datetime.now(timezone.utc)
    stamps = [
        (today - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S"),
        (today - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S"),
        (today - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S"),
    ]
    with connect(db_path) as conn:
        for run_id, stamp in zip(("RUN-1", "RUN-1", "RUN-2"), stamps):
            conn.execute(
                "INSERT INTO decisions(finding_id, run_id, decision, actor, channel, superseded, created_at) "
                "VALUES('F-001', ?, 'DISMISS', 'user', 'terminal', 0, ?)",
                (run_id, stamp),
            )
        conn.execute(
            "UPDATE findings SET lifecycle='SUPPRESSED', suppression_rule_id='LRULE-TEST', "
            "execution_eligible=0 WHERE finding_id='F-001'"
        )
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-1'")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-2', 'demo', 'DISPATCHED')")
        conn.commit()

    # A material change of the code at the location reopens it, and the rule must not take it back in this run.
    target.write_text("def compute(x):\n    return (x * 999999) / 0\n", encoding="utf-8")
    stats2 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-2", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-2", repo_path=repo,
    )
    fin2 = _verify_and_finalize(
        db_path, "RUN-2", stats2["verification_run_id"], [finding], conv_id="conv-v-2",
        excerpt_override="return (x * 999999) / 0",
    )

    assert fin2["stats"]["reopened_suppressed"] == 1
    assert fin2["stats"]["reopened_material_change"] == 1
    assert fin2["stats"]["suppressed_by_learning"] == 0
    reopened = _finding(db_path, "F-001")
    assert reopened["lifecycle"] == "OPEN"
    assert reopened["suppression_rule_id"] is None
    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["dismissals"] == 3 and rules[0]["runs"] == 2 and rules[0]["applies"] == 0
    assert learning.rule_is_active(rules[0])

    # One run later, on the same evidence, the rule still does not take it back: only a new dismissal can.
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-2'")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-3', 'demo', 'DISPATCHED')")
        conn.commit()
    stats3 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-3", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-3", repo_path=repo,
    )
    fin3 = _verify_and_finalize(
        db_path, "RUN-3", stats3["verification_run_id"], [finding], conv_id="conv-v-3",
        excerpt_override="return (x * 999999) / 0",
    )
    assert fin3["stats"]["suppressed_by_learning"] == 0
    still_open = _finding(db_path, "F-001")
    assert still_open["lifecycle"] == "OPEN"
    assert still_open["suppression_rule_id"] is None

    # The code changes again before anyone looks: new evidence, still no human dismissal since the reopening, so the
    # rule still does not take it back.
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-3'")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-4', 'demo', 'DISPATCHED')")
        conn.commit()
    target.write_text("def compute(x):\n    return (x * 424242) // 1\n", encoding="utf-8")
    stats4 = ingest_findings(
        db_path, project_key="demo", run_id="RUN-4", findings=[finding],
        report_dir=tmp_path / "reports" / "RUN-4", repo_path=repo,
    )
    fin4 = _verify_and_finalize(
        db_path, "RUN-4", stats4["verification_run_id"], [finding], conv_id="conv-v-4",
        excerpt_override="return (x * 424242) // 1",
    )
    assert fin4["stats"]["suppressed_by_learning"] == 0
    assert _finding(db_path, "F-001")["lifecycle"] == "OPEN"


def test_a_provider_that_cannot_embed_still_matches_the_exact_pattern(tmp_path: Path) -> None:
    """A dead embedding provider answers 0.0 for every pair: the exact key still finds the rule, never a duplicate."""
    from agi_maestro import local_models

    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    dead = similarity.OllamaEmbeddingProvider(
        local_models.REGISTRY[2],
        "http://127.0.0.1:11434",
        http=lambda *args, **kwargs: (0, None, "connection refused"),
    )
    assert similarity.similarity_with_cache(None, dead, "the same text", "the same text") == 0.0

    first = _learn(db_path, RUN3, now=NOW, provider=dead)
    assert len(first["learned"]["created"]) == 1
    rules = _rules(db_path)
    assert len(rules) == 1
    assert rules[0]["dismissals"] == 3 and rules[0]["runs"] == 2
    assert _finding(db_path, "F-4")["lifecycle"] == "SUPPRESSED"

    # The second replay finds the rule by its exact exemplar: no duplicate insert, no IntegrityError.
    second = _learn(db_path, RUN3, now=NOW, provider=dead)
    assert second["learned"]["created"] == []
    assert len(_rules(db_path)) == 1
    assert _finding(db_path, "F-4")["lifecycle"] == "SUPPRESSED"


# --- the protected classes --------------------------------------------------------------------------------------


def _protected_cases() -> list[tuple[str, dict[str, Any]]]:
    """Every protected class, as the finding fields that make it one."""
    return [
        ("sec-secrets", {"check_id": "SEC-SECRETS", "severity": "MEDIUM"}),
        ("critical", {"check_id": CHECK, "severity": "CRITICAL"}),
        ("high-sec", {"check_id": "SEC-INJECTION", "severity": "HIGH"}),
        ("high-ci-security", {"check_id": "INFRA-CI-SECURITY", "severity": "HIGH"}),
        ("rubric-repository", {"check_id": CHECK, "severity": "MEDIUM", "rubric_source": "repository"}),
        ("rubric-user", {"check_id": CHECK, "severity": "MEDIUM", "rubric_source": "user"}),
    ]


@pytest.mark.parametrize("name,overrides", _protected_cases(), ids=[one[0] for one in _protected_cases()])
def test_a_protected_class_is_never_suppressed(
    tmp_path: Path, name: str, overrides: dict[str, Any]
) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3, **overrides)
        conn.commit()

    result = _learn(db_path, RUN3, now=NOW)

    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"
    assert result["applied"]["count"] == 0
    assert any(one["finding_id"] == "F-4" for one in result["applied"]["protected"])


def test_a_finding_with_runtime_signals_is_never_suppressed(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.execute(
            """INSERT INTO runtime_signatures(
                   project_key, signature_hash, template, level, count, first_seen_at, last_seen_at,
                   mapped_location)
               VALUES(?, 'sig-1', 'ValueError: boom', 'ERROR', 4, '2026-12-01 10:00:00',
                      '2026-12-02 10:00:00', 'src/app.py:5')""",
            (PROJECT_KEY,),
        )
        conn.commit()

    result = _learn(db_path, RUN3, now=NOW)

    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"
    assert any("runtime" in str(one["reason"]) for one in result["applied"]["protected"])


def test_a_medium_finding_of_a_plain_check_is_suppressed(tmp_path: Path) -> None:
    """The control for the protected classes: the same history does suppress an ordinary finding."""
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3, check_id=CHECK, severity="MEDIUM")
        conn.commit()

    _learn(db_path, RUN3, now=NOW)

    assert _finding(db_path, "F-4")["lifecycle"] == "SUPPRESSED"


def test_only_an_approved_repository_rubric_is_a_rubric_source() -> None:
    """An unapproved or changed repository file changes nothing: only an approved one protects a check."""
    from agi_maestro.audit_catalog import resolve_profile
    from agi_maestro.rubrics import (
        REPOSITORY_SOURCE,
        USER_SOURCE,
        Rubric,
        RubricSource,
        apply_rubrics,
        rubric_source_for,
    )

    profile = resolve_profile("standard")
    user = RubricSource(source=USER_SOURCE)
    pending = RubricSource(source=REPOSITORY_SOURCE, state="pending", enable_checks=["BUG-ERRORS"])
    resolved = apply_rubrics(profile, project_key=PROJECT_KEY, user=user, repository=pending)
    # The document still lists what the file asks for; the source is not the file's until a human approves it.
    assert resolved["rubrics"]["repository"]["enable_checks"] == ["BUG-ERRORS"]
    assert rubric_source_for(resolved, "BUG-ERRORS") is None

    approved = RubricSource(source=REPOSITORY_SOURCE, state="approved", enable_checks=["BUG-ERRORS"])
    resolved = apply_rubrics(profile, project_key=PROJECT_KEY, user=user, repository=approved)
    assert rubric_source_for(resolved, "BUG-ERRORS") == REPOSITORY_SOURCE

    # A checkless rubric of an unapproved file never protects ARCH-RUBRIC either.
    checkless = RubricSource(
        source=REPOSITORY_SOURCE,
        state="changed",
        rubrics=[Rubric(id="repo-rule", checks=(), text="Money is a Decimal.", source=REPOSITORY_SOURCE)],
    )
    resolved = apply_rubrics(profile, project_key=PROJECT_KEY, user=user, repository=checkless)
    assert rubric_source_for(resolved, "ARCH-RUBRIC") is None

    # The user's own rubric is trusted and still counts.
    trusted = RubricSource(
        source=USER_SOURCE,
        rubrics=[Rubric(id="user-rule", checks=("BUG-ERRORS",), text="Log and re-raise.", source=USER_SOURCE)],
    )
    resolved = apply_rubrics(profile, project_key=PROJECT_KEY, user=trusted, repository=pending)
    assert rubric_source_for(resolved, "BUG-ERRORS") == USER_SOURCE


def test_the_tool_upsert_records_the_rubric_source_of_the_check(tmp_path: Path) -> None:
    """A tool finding of a check an approved rubric enabled records the source, so it is never suppressed."""
    from agi_maestro import tool_runner
    from agi_maestro.audit_catalog import resolve_profile
    from agi_maestro.rubrics import REPOSITORY_SOURCE, USER_SOURCE, RubricSource, apply_rubrics

    db_path, _repo = _seed(tmp_path)
    profile = apply_rubrics(
        resolve_profile("standard"),
        project_key=PROJECT_KEY,
        user=RubricSource(source=USER_SOURCE),
        repository=RubricSource(source=REPOSITORY_SOURCE, state="approved", enable_checks=["BUG-ERRORS"]),
    )
    with connect(db_path) as conn:
        finding_id = tool_runner._upsert_tool_finding(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id=RUN1,
            verification_run_id="VRUN-TOOL-RUBRIC",
            snapshot_id=None,
            base_commit_sha=None,
            tool="ruff",
            record={"version": "0.6.0", "mode": "path", "config_hash": "abc123", "check_id": "BUG-ERRORS"},
            hits=[
                {
                    "check_id": "BUG-ERRORS",
                    "rule": "F821",
                    "file": FILE,
                    "line_start": 4,
                    "line_end": 4,
                    "message": "undefined name",
                    "severity": "MEDIUM",
                }
            ],
            fingerprint="fp-tool-rubric",
            resolved_profile=profile,
        )
        conn.commit()
        row = conn.execute(
            "SELECT check_id, rubric_source FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
    assert row["check_id"] == "BUG-ERRORS"
    assert row["rubric_source"] == REPOSITORY_SOURCE
    # A run without a resolved profile has no rubric: the row records none.
    assert tool_runner._rubric_source_for(None, "BUG-ERRORS") is None


# --- the switch -------------------------------------------------------------------------------------------------


def test_the_switch_turns_the_suppression_off(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()

    result = _learn(db_path, RUN3, now=NOW, config={"learning": {"auto_suppress": False}})

    assert result["applied"]["enabled"] is False
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


def test_the_stored_switch_wins_over_the_file(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        learning.set_auto_suppress(conn, enabled=False)
        conn.commit()
        assert learning.auto_suppress_enabled({"learning": {"auto_suppress": True}}, conn=conn) is False
        learning.set_auto_suppress(conn, enabled=True, project_key=PROJECT_KEY)
        conn.commit()
        assert learning.auto_suppress_enabled({}, conn=conn, project_key=PROJECT_KEY) is True
        assert learning.auto_suppress_enabled({}, conn=conn) is False


def test_the_switch_is_a_strict_boolean() -> None:
    with pytest.raises(ValueError, match="must be true or false"):
        learning.learning_settings({"learning": {"auto_suppress": "yes"}})
    with pytest.raises(ValueError, match="unknown key"):
        learning.learning_settings({"learning": {"auto_supress": False}})
    assert learning.learning_settings({})["auto_suppress"] is True


# --- the channel ------------------------------------------------------------------------------------------------


def test_the_channel_is_set_server_side_even_when_a_caller_passes_another_value(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _add_run(conn, "RUN-CH", status="READY_FOR_REVIEW")
        _insert_finding(conn, "F-CH", "RUN-CH")
        conn.commit()

    dispatcher = AuditorMCPDispatcher(db_path, client={"kind": "advisor-session"})
    dispatcher.call_tool(
        "agimaestro_save_decisions",
        {
            "project_key": PROJECT_KEY,
            "run_id": "RUN-CH",
            "actor": "terminal",
            "decisions": [{"finding_id": "F-CH", "decision": "DISMISS"}],
        },
    )

    with connect(db_path) as conn:
        row = conn.execute("SELECT channel, actor FROM decisions WHERE finding_id='F-CH'").fetchone()
    assert row["channel"] == "advisor"
    assert row["actor"] == "terminal"


def test_a_registered_chat_client_is_the_chat_channel() -> None:
    assert learning.channel_for_mcp_client({"kind": "claude-code"}) == "chat"
    assert learning.channel_for_mcp_client({"kind": "generic"}) == "chat"
    assert learning.channel_for_mcp_client({"kind": "advisor-session"}) == "advisor"
    assert learning.channel_for_mcp_client(None) == "unknown"
    assert learning.channel_for_policy() == "policy"


def test_the_cli_channel_is_the_advisor_under_the_advisor_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """The advisor's CLI runs in the foreground terminal: its TTYs never make its decisions a human's."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.delenv("AGI_MAESTRO_ROLE", raising=False)
    assert learning.channel_for_cli() == "terminal"

    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    assert learning.channel_for_cli() == "advisor"


def test_the_cli_sets_the_channel_from_its_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _add_run(conn, "RUN-TTY", status="READY_FOR_REVIEW")
        _insert_finding(conn, "F-TTY", "RUN-TTY")
        conn.commit()
    _cli(tmp_path, monkeypatch, [
        "save-decisions", "--project", PROJECT_KEY, "--run-id", "RUN-TTY",
        "--decisions-json", json.dumps([{"finding_id": "F-TTY", "decision": "DISMISS"}]),
    ])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    cli.main()

    # One active run per project: the second run starts after the first one's decision.
    with connect(db_path) as conn:
        _add_run(conn, "RUN-PIPE", status="READY_FOR_REVIEW")
        _insert_finding(conn, "F-PIPE", "RUN-PIPE")
        conn.commit()
    _cli(tmp_path, monkeypatch, [
        "save-decisions", "--project", PROJECT_KEY, "--run-id", "RUN-PIPE",
        "--decisions-json", json.dumps([{"finding_id": "F-PIPE", "decision": "DISMISS"}]),
    ])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    cli.main()

    with connect(db_path) as conn:
        channels = {
            str(row["finding_id"]): str(row["channel"])
            for row in conn.execute("SELECT finding_id, channel FROM decisions").fetchall()
        }
    assert channels["F-TTY"] == "terminal"
    assert channels["F-PIPE"] == "unknown"


def test_an_unknown_channel_is_refused_rather_than_stored(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _add_run(conn, "RUN-BAD", status="READY_FOR_REVIEW")
        _insert_finding(conn, "F-BAD", "RUN-BAD")
        conn.commit()
    with pytest.raises(ValueError, match="Unknown decision channel"):
        save_decisions(
            db_path,
            project_key=PROJECT_KEY,
            run_id="RUN-BAD",
            decisions=[{"finding_id": "F-BAD", "decision": "DISMISS"}],
            channel="terminal-ish",
        )


# --- SUPPRESSED everywhere DISMISSED is handled -----------------------------------------------------------------


def test_suppressed_is_an_allowed_lifecycle_and_the_listing_hides_it_by_default(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)

    assert "SUPPRESSED" in ALLOWED_LIFECYCLES
    default = list_project_findings(db_path, project_key=PROJECT_KEY, run_id=RUN3)
    assert [one["finding_id"] for one in default] == []
    shown = list_project_findings(
        db_path, project_key=PROJECT_KEY, run_id=RUN3, include_dismissed=True
    )
    assert [one["finding_id"] for one in shown] == ["F-4"]
    assert shown[0]["lifecycle"] == "SUPPRESSED"
    assert shown[0]["suppression_rule_id"]


def test_the_mcp_listing_shows_a_suppressed_finding_only_with_include_dismissed(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    dispatcher = AuditorMCPDispatcher(db_path)

    hidden = dispatcher.call_tool(
        "agimaestro_list_findings", {"project_key": PROJECT_KEY, "run_id": RUN3}
    )
    shown = dispatcher.call_tool(
        "agimaestro_list_findings",
        {"project_key": PROJECT_KEY, "run_id": RUN3, "include_dismissed": True},
    )

    assert hidden["count"] == 0
    assert [one["finding_id"] for one in shown["findings"]] == ["F-4"]
    assert shown["findings"][0]["lifecycle"] == "SUPPRESSED"


def test_the_sarif_document_names_the_learning_rule(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    rule_id = _rules(db_path)[0]["rule_id"]

    document = build_sarif(db_path, RUN3)

    results = [one for one in document["runs"][0]["results"] if one["ruleId"] == CHECK]
    assert len(results) == 1
    suppression = results[0]["suppressions"][0]
    assert suppression["kind"] == "external"
    assert rule_id in suppression["justification"]
    assert "agimaestro learning undo" in suppression["justification"]


def test_the_tool_upsert_keeps_a_suppressed_finding_suppressed(tmp_path: Path) -> None:
    """The tool upsert keeps a suppressed tool finding's lifecycle instead of resetting it to OPEN."""
    from agi_maestro import tool_runner

    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn,
            "F-TOOL",
            RUN1,
            check_id="SEC-INJECTION",
            severity="MEDIUM",
            lifecycle="SUPPRESSED",
            tool_evidence_json=json.dumps(
                {
                    "tool": "semgrep",
                    "version": "1.90.0",
                    "mode": "path",
                    "image": None,
                    "config_hash": "abc123",
                    "rule": "rule",
                    "occurrences": 1,
                    "check_id": "SEC-INJECTION",
                    "fingerprint": "fp-F-TOOL",
                }
            ),
        )
        conn.commit()
        result = tool_runner._upsert_tool_finding(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id=RUN2,
            verification_run_id="VRUN-TOOL-1",
            snapshot_id=None,
            base_commit_sha=None,
            tool="semgrep",
            record={"version": "1.90.0", "mode": "path", "config_hash": "abc123", "check_id": "SEC-INJECTION"},
            hits=[
                {
                    "check_id": "SEC-INJECTION",
                    "rule": "rule",
                    "file": FILE,
                    "line_start": 4,
                    "line_end": 5,
                    "message": "shell=True",
                    "severity": "MEDIUM",
                }
            ],
            fingerprint="fp-F-TOOL",
        )
        conn.commit()
        row = conn.execute(
            "SELECT lifecycle, suppression_rule_id FROM findings WHERE finding_id='F-TOOL'"
        ).fetchone()
    assert result is None, "a suppressed finding is not OPEN, so the upsert returns no id"
    assert row["lifecycle"] == "SUPPRESSED"


def test_the_advisory_cap_does_not_count_a_suppressed_advisory(tmp_path: Path) -> None:
    from agi_maestro.verification import _advisory_stays_closed

    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-ADV", RUN1, check_id="TEST-GAP", lifecycle="SUPPRESSED")
        conn.commit()
        candidate = {
            "fingerprint": "fp-F-ADV",
            "check_id": "TEST-GAP",
            "file_path": FILE,
            "line_start": 4,
            "line_end": 5,
            "evidence": "except Exception: pass",
        }
        assert _advisory_stays_closed(conn, PROJECT_KEY, candidate) is True


def test_a_suppressed_advisory_is_closed_for_the_cap_and_the_export(tmp_path: Path) -> None:
    """A SUPPRESSED advisory takes no slot of the noise cap and no issue export lists it."""
    from agi_maestro.advisories import list_open_advisories
    from agi_maestro.verification import CLOSED_ADVISORY_LIFECYCLES, _advisories_already_kept

    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-ADV-OPEN", RUN1, check_id="TEST-GAP")
        _insert_finding(conn, "F-ADV-SUP", RUN1, check_id="TEST-GAP", lifecycle="SUPPRESSED")
        conn.execute(
            "UPDATE findings SET evidence_class='E4', advisory_origin='advisory' "
            "WHERE finding_id IN ('F-ADV-OPEN', 'F-ADV-SUP')"
        )
        conn.commit()
        # The cap counts the open advisory only: the suppressed one is closed, exactly as a dismissed one is.
        assert _advisories_already_kept(conn, RUN1) == 1

    assert "SUPPRESSED" in CLOSED_ADVISORY_LIFECYCLES
    open_advisories = list_open_advisories(db_path, project_key=PROJECT_KEY, run_id=RUN1)
    assert [one["finding_id"] for one in open_advisories] == ["F-ADV-OPEN"]


def test_a_suppressed_finding_is_never_cross_source_merged() -> None:
    """A tool hit is never merged into a SUPPRESSED finding: the merge would hide it behind the rule."""
    from agi_maestro import finding_merge

    assert "SUPPRESSED" in finding_merge.CROSS_SOURCE_BLOCKED_LIFECYCLES
    provider = similarity.DeterministicShingleProvider()
    agent = {
        "finding_id": "F-AGENT",
        "run_id": RUN1,
        "check_id": "SEC-INJECTION",
        "file_path": FILE,
        "line_start": 4,
        "line_end": 5,
        "title": TITLE,
        "evidence": "except Exception: pass",
        "lifecycle": "SUPPRESSED",
        "origin": "agent",
        "evidence_class": "E2",
    }
    tool = {
        "finding_id": "F-TOOL",
        "run_id": RUN1,
        "check_id": "SEC-INJECTION",
        "file_path": FILE,
        "line_start": 4,
        "line_end": 5,
        "title": TITLE,
        "evidence": "except Exception: pass",
        "lifecycle": "OPEN",
        "origin": "tool",
        "evidence_class": "E1",
    }
    assert finding_merge._match_method(agent, tool, provider, {}, None, audit_run_id=RUN1) is None

    # The control: the same pair merges on the check family once the finding is open.
    agent["lifecycle"] = "OPEN"
    assert finding_merge._match_method(agent, tool, provider, {}, None, audit_run_id=RUN1) == "family"


def test_a_human_decision_clears_the_suppression_rule(tmp_path: Path) -> None:
    """A decision on a SUPPRESSED finding makes it the user's again: no stale suppression_rule_id is left."""
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _add_run(conn, "RUN-DEC", status="READY_FOR_REVIEW")
        _insert_finding(conn, "F-DEC", "RUN-DEC", lifecycle="SUPPRESSED", execution_eligible=0)
        conn.execute(
            "UPDATE findings SET suppression_rule_id='LRULE-1' WHERE finding_id='F-DEC'"
        )
        conn.commit()

    save_decisions(
        db_path,
        project_key=PROJECT_KEY,
        run_id="RUN-DEC",
        decisions=[{"finding_id": "F-DEC", "decision": "DISMISS"}],
        channel="terminal",
    )

    row = _finding(db_path, "F-DEC")
    assert row["lifecycle"] == "DISMISSED"
    assert row["suppression_rule_id"] is None


# --- the commands -----------------------------------------------------------------------------------------------


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def test_learning_rules_is_read_only_and_needs_no_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["learning", "rules", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert document["count"] == 0
    assert document["auto_suppress"]["enabled"] is True
    assert document["rules"] == [] and document["tombstones"] == []


def test_an_invalid_learning_section_refuses_with_exit_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `[learning]` key the section does not have, or a value that is not a boolean, is exit 2 like `[retention]`."""
    _cli(tmp_path, monkeypatch, ["learning", "rules", "--json"])
    monkeypatch.setattr(
        "agi_maestro.paths.load_config", lambda *args, **kwargs: {"learning": {"auto_supress": False}}
    )
    with pytest.raises(Usage, match="unknown key"):
        cli.main()

    monkeypatch.setattr(
        "agi_maestro.paths.load_config", lambda *args, **kwargs: {"learning": {"auto_suppress": "yes"}}
    )
    with pytest.raises(Usage, match="must be true or false"):
        cli.main()


def test_learning_undo_refuses_without_a_tty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["learning", "undo", "LRULE-1"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()


def test_learning_undo_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["learning", "undo", "LRULE-1"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()


def test_learning_disable_refuses_without_a_tty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["learning", "disable"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()


def test_learning_disable_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["learning", "disable", "--project", PROJECT_KEY])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()


def test_learning_disable_writes_the_switch_after_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["learning", "disable", "--project", PROJECT_KEY])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda: f"disable learning {PROJECT_KEY}")
    cli.main()
    with connect(db) as conn:
        assert learning.auto_suppress_enabled({}, conn=conn, project_key=PROJECT_KEY) is False
        assert learning.auto_suppress_enabled({}, conn=conn) is True


def test_learning_undo_reopens_after_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    rule_id = _rules(db_path)[0]["rule_id"]
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "learning", "undo", rule_id])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda: f"undo {rule_id}")
    cli.main()
    assert _finding(db_path, "F-4")["lifecycle"] == "OPEN"


# --- the read surfaces ------------------------------------------------------------------------------------------


def test_the_three_read_surfaces_build_from_one_function(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)

    direct = learning.rules_document(db_path)
    mcp = AuditorMCPDispatcher(db_path).call_tool("agimaestro_learning_rules", {})
    api = EngineApi.learning_rules_document(SimpleNamespace(db_path=db_path), project_key=None)

    for document in (mcp, api):
        assert document["count"] == direct["count"] == 1
        assert document["rules"][0]["rule_id"] == direct["rules"][0]["rule_id"]
        assert document["rules"][0]["suppressed_findings"] == 1
        assert document["auto_suppress"]["enabled"] is True


def test_the_http_api_serves_the_rules_and_refuses_the_human_only_routes(tmp_path: Path) -> None:
    """`GET /api/v1/learning/rules` is the read surface; undo, disable and enable are never on HTTP."""
    from agi_maestro.engine import api

    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)

    api.ensure_token(tmp_path)
    server = api.start_server(home=tmp_path, db_path=db_path)
    try:
        token = str(api.read_token(tmp_path) or "")
        status, document = _http_call(server, "GET", "/api/v1/learning/rules", token)
        assert status == 200
        assert document["count"] == 1
        assert document["rules"][0]["suppressed_findings"] == 1
        assert document["auto_suppress"]["enabled"] is True

        for path in ("/api/v1/learning/undo", "/api/v1/learning/disable", "/api/v1/learning/enable"):
            status, _body = _http_call(server, "POST", path, token, body=b"{}")
            assert status == 404, path
    finally:
        server.stop()


def test_status_carries_the_learning_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    # The status document reads the machine's free disk; the test answers it instead.
    monkeypatch.setattr(
        "agi_maestro.mcp_server.check_disk_space",
        lambda *args, **kwargs: {"ok": True, "free_mb": 4096, "min_free_mb": 10},
    )

    status = AuditorMCPDispatcher(db_path).call_tool("agimaestro_get_status", {})

    assert status["learning"]["rules"] == 1
    assert status["learning"]["active_rules"] == 1
    assert status["learning"]["suppressed_findings"] == 1
    assert status["learning"]["auto_suppress"]["enabled"] is True


# --- the migration ----------------------------------------------------------------------------------------------


def test_the_migration_adds_the_channel_the_columns_and_the_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    assert SCHEMA_VERSION >= 36
    assert schema_version(db_path) == SCHEMA_VERSION
    with connect(db_path) as conn:
        decision_columns = {row["name"] for row in conn.execute("PRAGMA table_info(decisions)")}
        finding_columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "channel" in decision_columns
    assert {"suppression_rule_id", "rubric_source"} <= finding_columns
    assert {"learning_rules", "learning_tombstones"} <= tables


def test_an_older_decision_reads_as_unknown(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-OLD", RUN1)
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, actor, superseded) "
            "VALUES('F-OLD', ?, 'DISMISS', 'user', 0)",
            (RUN1,),
        )
        conn.commit()
        row = conn.execute("SELECT channel FROM decisions WHERE finding_id='F-OLD'").fetchone()
    assert row["channel"] == "unknown"


def test_the_migration_runs_on_a_database_that_stopped_at_35(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("DROP TABLE learning_rules")
        conn.execute("DROP TABLE learning_tombstones")
        conn.execute("PRAGMA user_version = 35")
        conn.commit()
    assert schema_version(db_path) == 35

    result = initialize(db_path, backup=False)

    assert [one["version"] for one in result["applied"]] == list(range(36, SCHEMA_VERSION + 1))
    assert schema_version(db_path) == SCHEMA_VERSION
    with connect(db_path) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"learning_rules", "learning_tombstones"} <= tables


# --- retention --------------------------------------------------------------------------------------------------


def test_the_rules_and_the_tombstones_have_a_retention_category(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    _dismiss_three_over_two_runs(db_path)
    with connect(db_path) as conn:
        _insert_finding(conn, "F-4", RUN3)
        conn.commit()
    _learn(db_path, RUN3, now=NOW)
    rule_id = _rules(db_path)[0]["rule_id"]
    learning.undo_rule(
        db_path, rule_id, now=NOW, jsonl_path=tmp_path / "logs" / "audit-events.jsonl"
    )
    with connect(db_path) as conn:
        conn.execute("UPDATE learning_rules SET last_dismissed_at='2020-01-01 00:00:00'")
        conn.execute("UPDATE learning_tombstones SET created_at='2020-01-01 00:00:00'")
        conn.commit()

    assert maintenance.RECORD_DATE_COLUMNS[maintenance.LEARNING_RULE_TABLE] == "last_dismissed_at"
    assert maintenance.RECORD_DATE_COLUMNS[maintenance.LEARNING_TOMBSTONE_TABLE] == "created_at"
    cutoff = "2021-01-01 00:00:00"
    rules = maintenance._prune_learning_rules(db_path, cutoff=cutoff, dry_run=False)
    tombstones = maintenance._prune_learning_tombstones(db_path, cutoff=cutoff, dry_run=False)
    assert rules["count"] == 1 and tombstones["count"] == 1
    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM learning_rules").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM learning_tombstones").fetchone()[0] == 0


def test_the_prune_document_carries_both_categories(tmp_path: Path) -> None:
    db_path, _repo = _seed(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    runtime = SimpleNamespace(command=["docker"])
    runner = lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="")  # noqa: E731
    document = maintenance.prune(
        db_path, home, config={}, dry_run=True, runtime=runtime, runner=runner
    )
    assert "learning_rules" in document["categories"]
    assert "learning_tombstones" in document["categories"]


# --- the similarity the group reuses ----------------------------------------------------------------------------


def test_the_group_reuses_the_providers_threshold() -> None:
    provider = similarity.DeterministicShingleProvider()
    text = learning.pattern_text({"title": TITLE, "check_id": CHECK, "file_path": FILE})
    assert learning.group_id_for(provider, text) == learning.group_id_for(provider, text)
    assert learning.group_id_for(provider, text) != learning.group_id_for(provider, text + " x")
    assert learning._threshold_of(provider) == similarity.MERGE_THRESHOLD


# --- the provider's data directory (ADR 0021 §5) -------------------------------------------------------------------

def test_the_learning_pass_reads_the_key_from_the_callers_data_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An Engine job finalizes a run with its own ``app_home``, and the provider has to read the key there.

    ``embedding_settings.provider_for_project`` could not receive the data directory, so the pass looked the key up in
    the platform's default one and fell back with "the key file is missing" while the key was in the caller's own
    directory. The pass now hands its ``app_home`` down, exactly as the merge does.
    """
    calls: list[dict[str, Any]] = []

    def spy(conn: Any, project_key: str | None, *, home: Any = None) -> tuple[Any, str]:
        calls.append({"project_key": project_key, "home": home})
        return similarity.DeterministicShingleProvider(), ""

    from agi_maestro import embedding_settings

    monkeypatch.setattr(embedding_settings, "provider_for_project", spy)
    db_path, _repo = _seed(tmp_path)
    home = tmp_path / "job-home"
    home.mkdir()
    with connect(db_path) as conn:
        learning.learn_from_decisions(conn, project_key=PROJECT_KEY, app_home=home)
        learning.apply_rules(conn, project_key=PROJECT_KEY, audit_run_id=RUN3, app_home=home)
        conn.commit()

    assert calls and all(call["home"] == home for call in calls)
    assert all(call["project_key"] == PROJECT_KEY for call in calls)
