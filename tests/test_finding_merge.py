"""Cross-source dedup, drifted fingerprints and unmerge (ADR 0016 §4).

The phase 5 gate left one follow-up: an agent finding and a tool hit on the same defect stayed two findings, so a
report listed a Semgrep hit as "not fixed" although the fix removed it. These tests build the gate's pairs from its
own description, prove that a labelled set of distinct findings of the same files does not merge, and cover the
drifted fingerprint, the aliases, the repair gates, the human-only commands and the migration.

No test starts a tool binary, a container or an agent CLI: the tool recheck's runner is faked, and the merge pass is
called on a throw-away database.
"""

from __future__ import annotations

import builtins
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import (  # noqa: E402
    cli,
    embedding_settings,
    finding_merge,
    local_models,
    repair,
    similarity,
    tool_runner,
)
from agi_maestro.cli_exit import NeedsHuman  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from test_similarity import LABELLED_PAIRS, PHASE_FIVE_PAIRS, WORKFLOW_PATH, _repo  # noqa: E402

PROJECT_KEY = "p"
RUN = "RUN-MERGE-1"
RUN2 = "RUN-MERGE-2"
RUN3 = "RUN-MERGE-3"

SEMGREP_EVIDENCE: dict[str, Any] = {
    "tool": "semgrep",
    "version": "1.90.0",
    "mode": "path",
    "image": None,
    "config_hash": "abc123",
    "rule": "python.lang.security.audit.subprocess-shell-true",
    "occurrences": 1,
    "check_id": "SEC-INJECTION",
    "fingerprint": "fp-semgrep",
}

ZIZMOR_EVIDENCE: dict[str, Any] = {
    "tool": "zizmor",
    "version": "1.33.1",
    "mode": "path",
    "image": None,
    "config_hash": "def456",
    "rule": "excessive-permissions",
    "occurrences": 1,
    "check_id": "INFRA-CI-SECURITY",
    "fingerprint": "fp-zizmor",
}


# --- fixtures ---------------------------------------------------------------------------------------------------


def _seed(tmp_path: Path) -> tuple[Path, Path]:
    """A throw-away database with one project and one audit run, and the repository the findings cite."""
    repo = _repo(tmp_path)
    db_path = tmp_path / "db" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) VALUES(?,?,?,?)",
            (PROJECT_KEY, "Merge Project", str(repo), "agy-merge"),
        )
        _add_run(conn, RUN)
        conn.commit()
    return db_path, repo


def _add_run(conn: Any, run_id: str) -> None:
    # One active run per project: an earlier run of the fixture is finished before the next one starts.
    conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE project_key=?", (PROJECT_KEY,))
    conn.execute(
        """INSERT INTO audit_runs(run_id, project_key, trigger_source, status, primary_model,
               primary_model_attestation) VALUES(?,?,?,?,?,?)""",
        (run_id, PROJECT_KEY, "manual", "ANALYZING", "gemini-4-hydrogen-high", "RUNTIME_ATTESTED"),
    )


def _insert_finding(
    conn: Any,
    *,
    finding_id: str,
    fingerprint: str,
    title: str,
    check_id: str,
    file_path: str,
    line_start: int,
    line_end: int,
    run_id: str = RUN,
    evidence_class: str = "E2",
    tool_evidence: dict[str, Any] | None = None,
    lifecycle: str = "OPEN",
    last_seen_run_id: str | None = None,
    execution_eligible: int = 1,
) -> None:
    conn.execute(
        """INSERT INTO findings(
               finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
               severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
               lifecycle, verification_status, execution_eligible, first_seen_run_id, last_seen_run_id,
               tool_evidence_json, origin
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            finding_id,
            PROJECT_KEY,
            run_id,
            fingerprint,
            title,
            "security",
            check_id,
            evidence_class,
            "HIGH",
            "CONFIRMED",
            file_path,
            line_start,
            line_end,
            f"{title} at {file_path}:{line_start}",
            "The defect is reachable from untrusted input.",
            "Remove the dangerous argument.",
            lifecycle,
            "VERIFIED",
            execution_eligible,
            run_id,
            last_seen_run_id or run_id,
            json.dumps(tool_evidence, sort_keys=True) if tool_evidence else None,
            # The row's own origin (ADR 0016 §4): a row inserted with a tool's evidence is the tool's hit.
            "tool" if tool_evidence else "agent",
        ),
    )


def _rows(db_path: Path) -> dict[str, dict[str, Any]]:
    with connect(db_path) as conn:
        return {str(row["finding_id"]): dict(row) for row in conn.execute("SELECT * FROM findings")}


def _as_tool(finding: dict[str, Any], tool: str = "semgrep") -> dict[str, Any]:
    """The same finding as a tool's E1 hit: the tool's evidence, with the tool's own check and fingerprint."""
    item = dict(finding)
    item["evidence_class"] = "E1"
    item["tool_evidence_json"] = json.dumps({
        "tool": tool,
        "version": "1.90.0",
        "mode": "path",
        "image": None,
        "config_hash": "abc123",
        "rule": "rule",
        "occurrences": 1,
        "check_id": item["check_id"],
        "fingerprint": f"fp-{item['finding_id']}",
    })
    return item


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


@pytest.fixture(autouse=True)
def _no_local_model_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test probes the machine for Ollama, downloads an installer or pulls a model (ADR 0016 §4).

    The runtime probe answers "not installed", and the consent plan installs nothing, so a `yes` records the answer
    and falls back with the reason. A test that wants the local provider registers a fake in
    `similarity.PROVIDER_FACTORIES` instead.
    """
    monkeypatch.setattr(
        local_models,
        "detect_runtime",
        lambda **kwargs: local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON),
    )
    monkeypatch.setattr(
        cli,
        "_local_consent_plan",
        lambda: (
            local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON),
            local_models.InstallPlan(local_models.INSTALL_NONE, "linux", reason="no pinned checksum in a test"),
            None,
        ),
    )


# --- the decision -----------------------------------------------------------------------------------------------


def test_the_phase_five_pairs_match_by_family(tmp_path: Path) -> None:
    """The gate's pairs: a Semgrep E1 hit and the agent's E2 command injection; zizmor's and the agent's permissions."""
    repo = _repo(tmp_path)
    for left, right in PHASE_FIVE_PAIRS:
        # A cross-source pair is one run's tool hit and agent finding, so both sides name that run.
        hit = {**_as_tool(left), "run_id": RUN}
        assert finding_merge.match_method(hit, {**right, "run_id": RUN}, repo_path=repo) == "family", left["title"]


def test_the_labelled_findings_of_the_same_files_do_not_merge(tmp_path: Path) -> None:
    """Twelve distinct findings of the same files, three to five lines apart, with different check families."""
    repo = _repo(tmp_path)
    for left, right in LABELLED_PAIRS:
        # One run's tool hit and agent finding, so the pair is eligible and only the family and the text decide it.
        hit = {**_as_tool(left), "run_id": RUN}
        assert finding_merge.match_method(hit, {**right, "run_id": RUN}, repo_path=repo) is None, (
            left["title"],
            right["title"],
        )


def test_two_tool_hits_never_merge(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    left = _as_tool(PHASE_FIVE_PAIRS[0][0], tool="semgrep")
    right = _as_tool(PHASE_FIVE_PAIRS[0][1], tool="zizmor")
    assert finding_merge.match_method(left, right, repo_path=repo) is None


def test_two_agent_findings_of_one_run_never_merge(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    left, right = PHASE_FIVE_PAIRS[0]
    assert finding_merge.match_method({**left, "run_id": RUN}, {**right, "run_id": RUN}, repo_path=repo) is None


def test_an_advisory_is_never_merged(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    left = _as_tool(PHASE_FIVE_PAIRS[0][0])
    right = {**PHASE_FIVE_PAIRS[0][1], "evidence_class": "E4"}
    assert finding_merge.match_method(left, right, repo_path=repo) is None


def test_a_finding_the_user_decided_on_is_not_merged_with_another_source(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    # One run's tool hit and agent finding, so only the decision can keep them apart.
    left = {**_as_tool(PHASE_FIVE_PAIRS[0][0]), "run_id": RUN}
    right = {**PHASE_FIVE_PAIRS[0][1], "run_id": RUN, "lifecycle": "DISMISSED"}
    assert finding_merge.match_method(left, right, repo_path=repo) is None


def test_the_check_family_is_the_prefix_up_to_the_second_dash() -> None:
    assert finding_merge.check_family("INFRA-CI-SECURITY") == "INFRA-CI"
    assert finding_merge.check_family("UI-A11Y-STATIC") == "UI-A11Y"
    assert finding_merge.check_family("SEC-INJECTION") == "SEC-INJECTION"
    assert finding_merge.check_family("BUG-LOGIC") == "BUG-LOGIC"
    assert finding_merge.check_family("") == ""
    # A one-word id is not a catalog check: the catalog's category is its family when the catalog knows it.
    assert finding_merge.check_family("LEGACY") == "LEGACY"


def test_the_line_gap_counts_the_lines_between_two_ranges() -> None:
    assert finding_merge.line_gap({"line_start": 10, "line_end": 12}, {"line_start": 11, "line_end": 14}) == 0
    assert finding_merge.line_gap({"line_start": 10, "line_end": 12}, {"line_start": 13, "line_end": 14}) == 0
    assert finding_merge.line_gap({"line_start": 10, "line_end": 12}, {"line_start": 18, "line_end": 20}) == 5
    assert finding_merge.line_gap({"line_start": 10, "line_end": 12}, {"line_start": 19, "line_end": 20}) == 6
    assert finding_merge.line_gap({"line_start": 10, "line_end": 12}, {"line_start": 1, "line_end": 2}) == 7
    assert finding_merge.line_gap({"line_start": None}, {"line_start": 1}) is None


# --- the merge at finalization ----------------------------------------------------------------------------------


def test_the_semgrep_hit_and_the_agent_finding_become_one_finding(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn,
            finding_id="F-AGENT",
            fingerprint="fp-agent",
            title="Command injection through shell=True in run()",
            check_id="SEC-INJECTION",
            file_path="src/app.py",
            line_start=4,
            line_end=5,
        )
        _insert_finding(
            conn,
            finding_id="F-SEMGREP",
            fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True "
                  "(src/app.py:5)",
            check_id="SEC-INJECTION",
            file_path="src/app.py",
            line_start=5,
            line_end=5,
            evidence_class="E1",
            tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["count"] == 1
    assert result["merged"][0] == {"survivor": "F-AGENT", "merged": "F-SEMGREP", "method": "family"}
    survivor = rows["F-AGENT"]
    assert survivor["merge_method"] == "family"
    assert survivor["evidence_class"] == "E2"  # the stronger class for display
    assert survivor["tool_evidence_json"]  # the tool's evidence, so the recheck still runs
    assert survivor["lifecycle"] == "OPEN"
    assert survivor["last_seen_run_id"] == RUN
    loser = rows["F-SEMGREP"]
    assert loser["lifecycle"] == "ARCHIVED"
    assert loser["merged_into_finding_id"] == "F-AGENT"
    assert loser["execution_eligible"] == 0
    sources = finding_merge.merged_sources(survivor)
    assert [source["finding_id"] for source in sources] == ["F-AGENT", "F-SEMGREP"]
    assert [source["role"] for source in sources] == ["survivor", "merged"]
    assert finding_merge.has_agent_e2_source(survivor) is True
    assert finding_merge.is_tool_finding(survivor) is True
    assert finding_merge.merge_summary(survivor) == "family (2 sources)"


def test_the_zizmor_hit_and_the_agent_permission_finding_become_one_finding(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn,
            finding_id="F-AGENT",
            fingerprint="fp-agent",
            title="Workflow grants write-all permissions to every job",
            check_id="INFRA-CI-SECURITY",
            file_path=WORKFLOW_PATH,
            line_start=6,
            line_end=7,
        )
        _insert_finding(
            conn,
            finding_id="F-ZIZMOR",
            fingerprint="fp-zizmor",
            title="excessive-permissions: workflow does not set permissions (.github/workflows/ci.yml:6)",
            check_id="INFRA-CI-SECURITY",
            file_path=WORKFLOW_PATH,
            line_start=6,
            line_end=7,
            evidence_class="E1",
            tool_evidence=ZIZMOR_EVIDENCE,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["count"] == 1
    assert result["merged"][0]["method"] == "family"
    assert rows["F-AGENT"]["merge_method"] == "family"
    assert rows["F-AGENT"]["evidence_class"] == "E2"
    assert rows["F-ZIZMOR"]["lifecycle"] == "ARCHIVED"


def test_the_labelled_findings_of_the_same_files_do_not_merge_in_the_database(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    ruff_evidence = {
        "tool": "ruff", "version": "0.14.0", "mode": "path", "image": None, "config_hash": "aaa",
        "rule": "F821", "occurrences": 1, "check_id": "BUG-STATIC", "fingerprint": "fp-a2",
    }
    hadolint_evidence = {
        "tool": "hadolint", "version": "2.14.0", "mode": "path", "image": None, "config_hash": "bbb",
        "rule": "DL3002", "occurrences": 1, "check_id": "INFRA-CONTAINER", "fingerprint": "fp-w2",
    }
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-A1", fingerprint="fp-a1",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-A2", fingerprint="fp-a2",
            title="F821: Undefined name `missing_name` (src/app.py:9)", check_id="BUG-STATIC",
            file_path="src/app.py", line_start=9, line_end=10,
            evidence_class="E1", tool_evidence=ruff_evidence,
        )
        _insert_finding(
            conn, finding_id="F-W1", fingerprint="fp-w1",
            title="Workflow grants write-all permissions to every job", check_id="INFRA-CI-SECURITY",
            file_path=WORKFLOW_PATH, line_start=6, line_end=7,
        )
        _insert_finding(
            conn, finding_id="F-W2", fingerprint="fp-w2",
            title="DL3002: Last USER should not be root (.github/workflows/ci.yml:12)",
            check_id="INFRA-CONTAINER",
            file_path=WORKFLOW_PATH, line_start=12, line_end=13,
            evidence_class="E1", tool_evidence=hadolint_evidence,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )
        conn.commit()
    assert result["count"] == 0
    assert {row["lifecycle"] for row in _rows(db_path).values()} == {"OPEN"}


def test_a_drifted_fingerprint_matches_and_keeps_its_decisions(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="DISMISSED",
        )
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, note, actor) VALUES(?,?,?,?,?)",
            ("F-OLD", RUN, "DISMISS", "Accepted risk for now", "user"),
        )
        _add_run(conn, RUN2)
        # The later run reports the same defect under a changed title, so its fingerprint drifted.
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
        aliases = {
            str(row["alias_fingerprint"]): str(row["finding_id"])
            for row in conn.execute("SELECT * FROM finding_aliases")
        }
        decisions = [dict(row) for row in conn.execute("SELECT * FROM decisions")]
    rows = _rows(db_path)
    assert result["count"] == 1
    assert result["merged"][0] == {"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}
    assert rows["F-OLD"]["lifecycle"] == "DISMISSED"  # the decision carries
    assert rows["F-OLD"]["merge_method"] == "fingerprint_drift"
    assert rows["F-OLD"]["last_seen_run_id"] == RUN2  # the run saw the same defect
    assert rows["F-NEW"]["lifecycle"] == "ARCHIVED"
    assert rows["F-NEW"]["merged_into_finding_id"] == "F-OLD"
    assert aliases == {"fp-old": "F-OLD", "fp-new": "F-OLD"}
    assert [row["finding_id"] for row in decisions] == ["F-OLD"]


def test_a_drifted_fingerprint_onto_a_resolved_finding_reopens_it(tmp_path: Path) -> None:
    """A regression whose fingerprint drifted is not hidden: it reopens the resolved finding, keeping its id."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="RESOLVED",
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
        history = [dict(row) for row in conn.execute("SELECT * FROM finding_history WHERE finding_id='F-OLD'")]
    rows = _rows(db_path)
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert rows["F-OLD"]["lifecycle"] == "OPEN"  # the regression is visible again
    assert rows["F-OLD"]["execution_eligible"] == 1  # the new run's finding was eligible
    assert rows["F-NEW"]["lifecycle"] == "ARCHIVED"
    assert any(row["reason"] == "REGRESSION_REOPENED" for row in history)


def test_a_drift_needs_the_similarity_not_only_the_check_family() -> None:
    """Two agent findings of different runs with one check family are two defects unless their text is similar."""
    left = {
        "finding_id": "F-OLD", "run_id": RUN, "title": "Command injection through shell=True in run()",
        "check_id": "SEC-INJECTION", "file_path": "src/app.py", "line_start": 4, "line_end": 5,
        "evidence_class": "E2", "lifecycle": "OPEN",
    }
    right = {
        "finding_id": "F-NEW", "run_id": RUN2,
        "title": "The retry loop swallows every exception and the caller never learns that the write failed",
        "check_id": "SEC-INJECTION", "file_path": "src/app.py", "line_start": 4, "line_end": 5,
        "evidence_class": "E2", "lifecycle": "OPEN",
    }
    assert finding_merge.check_family(left["check_id"]) == finding_merge.check_family(right["check_id"])
    provider = similarity.DeterministicShingleProvider()
    score = provider.similarity(similarity.finding_text(left, None), similarity.finding_text(right, None))
    assert score < finding_merge.MERGE_THRESHOLD, score
    assert finding_merge.match_method(left, right) is None
    # The same pair as this run's tool hit and this run's agent finding is a cross-source merge: the family is
    # enough there.
    assert finding_merge.match_method(_as_tool({**left, "run_id": RUN2}), right) == "family"


def test_a_merged_agent_finding_is_still_an_agent_finding_for_the_merge() -> None:
    """The origin decides the pair, not `tool_evidence_json`: a merged agent finding holds a tool source too."""
    left = {
        "finding_id": "F-OLD", "run_id": RUN, "title": "Command injection through shell=True in run()",
        "check_id": "SEC-INJECTION", "file_path": "src/app.py", "line_start": 4, "line_end": 5,
        "evidence_class": "E2", "lifecycle": "OPEN", "origin": "agent",
        "tool_evidence_json": json.dumps(SEMGREP_EVIDENCE),
    }
    right = {
        "finding_id": "F-NEW", "run_id": RUN2,
        "title": "The retry loop swallows every exception and the caller never learns that the write failed",
        "check_id": "SEC-INJECTION", "file_path": "src/app.py", "line_start": 4, "line_end": 5,
        "evidence_class": "E2", "lifecycle": "OPEN", "origin": "agent",
    }
    assert finding_merge.origin_of(left) == "agent"
    assert finding_merge.is_tool_finding(left) is True  # it carries a tool's evidence, and is still the agent's
    assert finding_merge.check_family(left["check_id"]) == finding_merge.check_family(right["check_id"])
    # Two agent findings of different runs: the family alone is not enough, so this is not a merge.
    assert finding_merge.match_method(left, right) is None
    # The same pair with the tool's own origin is still not a cross-source merge: the two sides are two runs, and a
    # cross-source pair is one run's tool hit and agent finding.
    assert finding_merge.match_method({**left, "origin": "tool"}, right) is None
    # One run's tool hit and agent finding is a cross-source merge: the family is enough there.
    assert finding_merge.match_method({**left, "origin": "tool", "run_id": RUN2}, right) == "family"


def test_an_earlier_runs_tool_hit_is_never_cross_source_merged_with_a_newer_runs_finding(tmp_path: Path) -> None:
    """A cross-source pair is one run's two sources, so the run is checked with or without `audit_run_id`."""
    db_path, repo = _seed(tmp_path)
    left, right = PHASE_FIVE_PAIRS[0]
    hit = {**_as_tool(left), "run_id": RUN}
    agent = {**right, "run_id": RUN2}
    # The decision: the check families match, but the two sides are two runs, so the pair is not one defect.
    assert finding_merge.check_family(hit["check_id"]) == finding_merge.check_family(agent["check_id"])
    assert finding_merge.match_method(hit, agent, repo_path=repo) is None
    assert finding_merge.match_method(hit, agent, repo_path=repo, audit_run_id=RUN2) is None
    # The database: the earlier run's hit stays its own finding.
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-TOOL", fingerprint="fp-tool",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
    assert result["count"] == 0
    assert {row["lifecycle"] for row in _rows(db_path).values()} == {"OPEN"}


def test_two_agent_findings_that_each_hold_a_tool_source_still_drift(tmp_path: Path) -> None:
    """The older finding survives as `fingerprint_drift` and keeps its own tool source, with no backdating."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        # The older finding already holds a tool source from an earlier merge; its own origin is still the agent's.
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-OLD'",
            (json.dumps(SEMGREP_EVIDENCE),),
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-NEW'",
            (json.dumps({**ZIZMOR_EVIDENCE, "check_id": "SEC-INJECTION"}),),
        )
        # Both rows were first seen at the same moment, so the id order alone would keep F-NEW: only the drift's own
        # rule (the existing finding keeps the id) can keep F-OLD. Nothing is backdated.
        conn.execute("UPDATE findings SET created_at='2026-01-01 00:00:00'")
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert rows["F-OLD"]["merge_method"] == "fingerprint_drift"
    assert rows["F-OLD"]["created_at"] == rows["F-NEW"]["created_at"]  # a tie, not a backdated survivor
    assert rows["F-OLD"]["origin"] == "agent"  # a merge never changes the survivor's origin
    assert json.loads(rows["F-OLD"]["tool_evidence_json"])["tool"] == "semgrep"  # its own tool source
    assert rows["F-NEW"]["lifecycle"] == "ARCHIVED"
    sources = finding_merge.merged_sources(rows["F-OLD"])
    assert [source["finding_id"] for source in sources] == ["F-OLD", "F-NEW"]
    assert [source["origin"] for source in sources] == ["agent", "agent"]
    # Both tool sources are kept: the survivor's own, and the one the merged-away finding held.
    assert [json.loads(source["tool_evidence_json"])["tool"] for source in sources] == ["semgrep", "zizmor"]


def test_a_same_tool_drift_keeps_the_newer_tool_evidence(tmp_path: Path) -> None:
    """Both drifting findings hold the same tool: the newer run's evidence wins, so the recheck reads the new rule."""
    db_path, repo = _seed(tmp_path)
    older = {**SEMGREP_EVIDENCE, "version": "1.90.0", "rule": "old-rule", "fingerprint": "fp-old"}
    newer = {**SEMGREP_EVIDENCE, "version": "1.91.0", "rule": "new-rule", "fingerprint": "fp-new"}
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-OLD'", (json.dumps(older),)
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-NEW'", (json.dumps(newer),)
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    kept = json.loads(rows["F-OLD"]["tool_evidence_json"])
    assert (kept["tool"], kept["version"], kept["rule"]) == ("semgrep", "1.91.0", "new-rule")
    # The older evidence is still one of the sources, so nothing the merge joined is lost.
    sources = finding_merge.merged_sources(rows["F-OLD"])
    assert [json.loads(source["tool_evidence_json"])["version"] for source in sources] == ["1.90.0", "1.91.0"]


def test_a_drift_onto_a_resolved_finding_reopens_it_when_both_hold_a_tool_source(tmp_path: Path) -> None:
    """Two tool-holding agent findings are a drift, so a resolved one is reopened as a regression."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="RESOLVED",
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-OLD'",
            (json.dumps(SEMGREP_EVIDENCE),),
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-NEW'",
            (json.dumps({**ZIZMOR_EVIDENCE, "check_id": "SEC-INJECTION"}),),
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
        history = [dict(row) for row in conn.execute("SELECT * FROM finding_history WHERE finding_id='F-OLD'")]
    rows = _rows(db_path)
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert rows["F-OLD"]["lifecycle"] == "OPEN"  # the regression is visible again
    assert rows["F-OLD"]["execution_eligible"] == 1
    assert rows["F-NEW"]["lifecycle"] == "ARCHIVED"
    assert any(row["reason"] == "REGRESSION_REOPENED" for row in history)


def test_a_merged_agent_finding_never_merges_on_the_family_alone(tmp_path: Path) -> None:
    """The pair the decision test proves is below the threshold stays two findings, tool source or not."""
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        conn.execute(
            "UPDATE findings SET tool_evidence_json=? WHERE finding_id='F-OLD'",
            (json.dumps(SEMGREP_EVIDENCE),),
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="The retry loop swallows every exception and the caller never learns that the write failed",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        # No repository: the similarity compares the titles, the checks and the files only, which is the pair the
        # decision test measures below the threshold.
        result = finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2)
        conn.commit()
    assert result["count"] == 0
    assert {row["lifecycle"] for row in _rows(db_path).values()} == {"OPEN"}


def test_a_later_run_that_produces_an_alias_matches_the_finding(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
        found = finding_merge.find_finding_by_alias(conn, PROJECT_KEY, "fp-new")
        assert found is not None and str(found["finding_id"]) == "F-OLD"
        assert finding_merge.aliases_of(conn, PROJECT_KEY, "F-OLD") == ["fp-new", "fp-old"]
        # The merged-away row is never matched by its own fingerprint again: the alias resolves it to the survivor,
        # so a later run that produces it updates that finding instead of inserting a row the archived one holds.
        from agi_maestro.db import find_finding_by_fingerprint

        for fingerprint in ("fp-new", "fp-old"):
            resolved = find_finding_by_fingerprint(conn, PROJECT_KEY, {}, fingerprint=fingerprint)
            assert resolved is not None and str(resolved["finding_id"]) == "F-OLD", fingerprint


def test_find_finding_by_fingerprint_follows_a_chain_to_the_live_survivor(tmp_path: Path) -> None:
    """A chain a merge left behind (a row merged into a row that was itself merged away) resolves to the survivor."""
    from agi_maestro.db import find_finding_by_fingerprint

    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-LIVE", fingerprint="fp-live",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-MIDDLE", fingerprint="fp-middle",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="ARCHIVED",
        )
        _insert_finding(
            conn, finding_id="F-ARCHIVED", fingerprint="fp-archived",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="ARCHIVED",
        )
        conn.execute("UPDATE findings SET merged_into_finding_id='F-MIDDLE' WHERE finding_id='F-ARCHIVED'")
        conn.execute("UPDATE findings SET merged_into_finding_id='F-LIVE' WHERE finding_id='F-MIDDLE'")
        conn.execute(
            "INSERT INTO finding_aliases(project_key, alias_fingerprint, finding_id) VALUES(?,?,?)",
            (PROJECT_KEY, "fp-archived", "F-ARCHIVED"),
        )
        conn.commit()
        resolved = find_finding_by_fingerprint(conn, PROJECT_KEY, {}, fingerprint="fp-archived")
        assert resolved is not None and str(resolved["finding_id"]) == "F-LIVE"
        assert finding_merge.find_finding_by_alias(conn, PROJECT_KEY, "fp-archived")["finding_id"] == "F-LIVE"
        # A cycle a bug could write stops instead of looping.
        conn.execute("UPDATE findings SET merged_into_finding_id='F-ARCHIVED' WHERE finding_id='F-LIVE'")
        assert find_finding_by_fingerprint(conn, PROJECT_KEY, {}, fingerprint="fp-archived") is None


def _verified_project(tmp_path: Path) -> tuple[Path, Path, str]:
    """A project, its repository and its head commit, seeded the way the second-pass tests seed one."""
    from test_second_pass_verification import _seed_project_and_run

    db_path, repo_dir, head = _seed_project_and_run(tmp_path, project_key="pay", run_id="RUN-MERGE-1")
    return db_path, repo_dir, head


def _publish_and_finalize(
    tmp_path: Path,
    db_path: Path,
    repo_dir: Path,
    *,
    run_id: str,
    findings: list[dict[str, Any]],
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Publish candidates, submit the verifier's verdicts and finalize the run (the evidence tests' pattern)."""
    from agi_maestro.db import ingest_findings
    from agi_maestro.verification import finalize_verified_report, submit_verification_results

    stats = ingest_findings(
        db_path,
        project_key="pay",
        run_id=run_id,
        findings=findings,
        report_dir=tmp_path / "reports" / run_id,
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
    return finalize_verified_report(db_path, audit_run_id=run_id, verification_run_id=vrun_id)


def _agent_candidate() -> dict[str, Any]:
    """A candidate of the seeded repository's negative-amount defect, on the lines the tool hit cites."""
    return {
        "finding_id": "F-AGENT-1",
        "fingerprint": "fp-agent-1",
        "title": "Negative amount bypasses check in charge_card",
        "check_id": "SEC-INJECTION",
        "subcategory": "INJECTION",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "file_path": "src/payment.py",
        "symbol": "charge_card",
        "line_start": 4,
        "line_end": 9,
        "evidence": "balance_delta = -amount",
        "impact": "A negative amount credits the account.",
        "recommendation": "Reject amount <= 0 before the charge.",
    }


def _confirmed_result(candidate_id: str) -> dict[str, Any]:
    """A verifier verdict that passes the deterministic evidence gate for ``src/payment.py``."""
    return {
        "candidate_finding_id": candidate_id,
        "verdict": "CONFIRMED",
        "verified_severity": "HIGH",
        "verified_confidence": "CONFIRMED",
        "technical_rationale": "Confirmed against the snapshot.",
        "source_evidence": {
            "file_path": "src/payment.py",
            "line_start": 4,
            "line_end": 9,
            "symbol": "charge_card",
            "evidence_excerpt": "balance_delta = -amount",
        },
        "remediation_review": "Rejecting a negative amount is safe.",
        "remediation_safe": True,
        "acceptance_criteria": "A negative amount is refused.",
    }


def test_a_subsequent_run_that_produces_a_merged_away_fingerprint_updates_the_survivor(tmp_path: Path) -> None:
    """The promotion resolves the merged-away fingerprint to the survivor instead of inserting a colliding row."""
    from agi_maestro.db import compute_finding_id
    from test_second_pass_verification import PRIMARY_MODEL

    db_path, repo_dir, head = _verified_project(tmp_path)
    hit = {
        "rule": "python.lang.security.audit.subprocess-shell-true",
        "message": "subprocess call with shell=True",
        "file": "src/payment.py",
        "line_start": 8,
        "line_end": 8,
        "severity": "HIGH",
        "check_id": "SEC-INJECTION",
        "line_hash": "c" * 32,
    }
    tool_fingerprint = tool_runner.hit_fingerprint("pay", "semgrep", hit)
    tool_id = compute_finding_id("pay", tool_fingerprint)[:96]
    with connect(db_path) as conn:
        tool_runner.record_tool_runs(conn, run_id="RUN-MERGE-1", results=[tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.90.0", mode="path", hits=[hit],
        )])
        conn.commit()
    first = _publish_and_finalize(
        tmp_path, db_path, repo_dir, run_id="RUN-MERGE-1",
        findings=[_agent_candidate()], results=[_confirmed_result("F-AGENT-1")],
    )
    # The run-level field names the provider, never the per-finding `merge_method`.
    assert first["stats"]["match_provider"] == "deterministic"
    assert "merge_method" not in first["stats"]
    assert "F-AGENT-1" in first["canonical_finding_ids"]
    assert tool_id not in first["canonical_finding_ids"]  # the merged-away row is not canonical
    with connect(db_path) as conn:
        merged = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT-1'").fetchone())
        archived = dict(conn.execute("SELECT * FROM findings WHERE finding_id=?", (tool_id,)).fetchone())
    assert merged["merge_method"] == "family"
    assert archived["lifecycle"] == "ARCHIVED" and archived["merged_into_finding_id"] == "F-AGENT-1"

    # The next run reports the same defect under the tool's fingerprint: the alias resolves it to the survivor.
    with connect(db_path) as conn:
        # One active run per project: the first run is finished before the next one starts.
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-MERGE-1'")
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash,
                   agent_conversation_id, primary_model, primary_model_attestation)
               VALUES('RUN-MERGE-2', 'pay', 'PRIMARY_AUDIT_RUNNING', ?, 'clean', ?, ?, 'RUNTIME_ATTESTED')""",
            (head, "conv-primary-run-merge-2", PRIMARY_MODEL),
        )
        conn.commit()
    second = _publish_and_finalize(
        tmp_path, db_path, repo_dir, run_id="RUN-MERGE-2",
        findings=[{**_agent_candidate(), "finding_id": "F-ALIAS-2", "fingerprint": tool_fingerprint}],
        results=[_confirmed_result("F-ALIAS-2")],
    )
    with connect(db_path) as conn:
        same_fingerprint = [
            dict(row) for row in conn.execute("SELECT * FROM findings WHERE fingerprint=?", (tool_fingerprint,))
        ]
        survivor = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT-1'").fetchone())
    assert [row["finding_id"] for row in same_fingerprint] == [tool_id]  # no second row was inserted
    assert same_fingerprint[0]["lifecycle"] == "ARCHIVED"
    assert survivor["run_id"] == "RUN-MERGE-2" and survivor["last_seen_run_id"] == "RUN-MERGE-2"
    assert "F-AGENT-1" in second["canonical_finding_ids"]
    assert tool_id not in second["canonical_finding_ids"]


def test_a_tool_hit_that_comes_back_refreshes_the_merged_finding(tmp_path: Path) -> None:
    """The next run's tool reports the same hit: the upsert refreshes the merged finding, never reopens the archive."""
    db_path, repo = _seed(tmp_path)
    hit = {
        "rule": "python.lang.security.audit.subprocess-shell-true",
        "message": "subprocess call with shell=True",
        "file": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "severity": "HIGH",
        "check_id": "SEC-INJECTION",
        "line_hash": "a" * 32,
    }
    fingerprint = tool_runner.hit_fingerprint(PROJECT_KEY, "semgrep", hit)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint=fingerprint,
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence={**SEMGREP_EVIDENCE, "fingerprint": fingerprint},
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        _add_run(conn, RUN2)
        tool_runner.record_tool_runs(conn, run_id=RUN2, results=[tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.91.0", mode="path", hits=[hit],
        )])
        conn.commit()
        ids = tool_runner.upsert_tool_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, verification_run_id="VRUN-2",
            snapshot_id=None, base_commit_sha=None,
        )
        conn.commit()
    rows = _rows(db_path)
    assert ids == ["F-AGENT"]
    assert rows["F-AGENT"]["lifecycle"] == "OPEN"
    assert json.loads(rows["F-AGENT"]["tool_evidence_json"])["version"] == "1.91.0"
    assert rows["F-SEMGREP"]["lifecycle"] == "ARCHIVED"
    assert rows["F-SEMGREP"]["merged_into_finding_id"] == "F-AGENT"


def test_a_tool_hit_that_resolves_through_an_alias_refreshes_the_merged_finding(tmp_path: Path) -> None:
    """The alias names an E2 survivor that holds a tool source: only its tool evidence changes, never its prose."""
    db_path, repo = _seed(tmp_path)
    hit = {
        "rule": "python.lang.security.audit.subprocess-shell-true",
        "message": "subprocess call with shell=True",
        "file": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "severity": "HIGH",
        "check_id": "SEC-INJECTION",
        "line_hash": "e" * 32,
    }
    fingerprint = tool_runner.hit_fingerprint(PROJECT_KEY, "semgrep", hit)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        before = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT'").fetchone())
        # The alias table names the survivor for a fingerprint no row holds: the hit is one of its sources.
        conn.execute(
            "INSERT INTO finding_aliases(project_key, alias_fingerprint, finding_id) VALUES(?,?,?)",
            (PROJECT_KEY, fingerprint, "F-AGENT"),
        )
        _add_run(conn, RUN2)
        tool_runner.record_tool_runs(conn, run_id=RUN2, results=[tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.91.0", mode="path", hits=[hit],
        )])
        conn.commit()
        ids = tool_runner.upsert_tool_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, verification_run_id="VRUN-2",
            snapshot_id=None, base_commit_sha=None,
        )
        conn.commit()
    rows = _rows(db_path)
    after = rows["F-AGENT"]
    assert ids == ["F-AGENT"]
    assert len(rows) == 2  # no third row was inserted for the hit
    for column in ("evidence_class", "title", "check_id", "evidence", "impact", "recommendation", "origin"):
        assert after[column] == before[column], column
    assert after["merge_method"] == "family"  # the merge is still there
    assert json.loads(after["tool_evidence_json"])["version"] == "1.91.0"  # the tool's own source, refreshed
    assert after["last_seen_run_id"] == RUN2
    assert rows["F-SEMGREP"]["lifecycle"] == "ARCHIVED"


def test_a_second_tool_hit_on_the_same_lines_never_joins_the_merged_finding(tmp_path: Path) -> None:
    """The survivor is re-read after each merge, so it already holds a tool source and takes no second tool hit."""
    db_path, repo = _seed(tmp_path)
    zizmor_evidence = {**ZIZMOR_EVIDENCE, "check_id": "SEC-INJECTION", "fingerprint": "fp-zizmor"}
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        _insert_finding(
            conn, finding_id="F-ZIZMOR", fingerprint="fp-zizmor",
            title="excessive-permissions: workflow does not set permissions",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=zizmor_evidence,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["count"] == 1
    assert result["merged"] == [{"survivor": "F-AGENT", "merged": "F-SEMGREP", "method": "family"}]
    # The second tool hit is its own finding: two tool hits are two checks, never one merged finding.
    assert rows["F-ZIZMOR"]["lifecycle"] == "OPEN"
    assert rows["F-ZIZMOR"]["merged_into_finding_id"] is None
    assert json.loads(rows["F-ZIZMOR"]["tool_evidence_json"])["tool"] == "zizmor"
    assert json.loads(rows["F-AGENT"]["tool_evidence_json"])["tool"] == "semgrep"


def test_a_second_merge_repoints_the_first_merges_alias_and_archive(tmp_path: Path) -> None:
    """A_new joins T1, then A_new joins the older A_old: T1 follows to A_old, so no chain is left behind."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        # The older finding keeps the id on a tie, so its age is what decides the survivor.
        conn.execute("UPDATE findings SET created_at='2026-01-01 00:00:00' WHERE finding_id='F-OLD'")
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        _insert_finding(
            conn, finding_id="F-T1", fingerprint="fp-t1",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            run_id=RUN2, evidence_class="E1",
            tool_evidence={**SEMGREP_EVIDENCE, "fingerprint": "fp-t1"},
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
        aliases = {
            str(row["alias_fingerprint"]): str(row["finding_id"])
            for row in conn.execute("SELECT * FROM finding_aliases")
        }
    rows = _rows(db_path)
    assert result["count"] == 2
    assert rows["F-NEW"]["merged_into_finding_id"] == "F-OLD"
    # The first merge's archive follows the second merge: it never points at a row that is itself merged away.
    assert rows["F-T1"]["merged_into_finding_id"] == "F-OLD"
    assert aliases == {"fp-old": "F-OLD", "fp-new": "F-OLD", "fp-t1": "F-OLD"}
    sources = finding_merge.merged_sources(rows["F-OLD"])
    assert [source["finding_id"] for source in sources] == ["F-OLD", "F-NEW", "F-T1"]
    assert [source["role"] for source in sources] == ["survivor", "merged", "merged"]


# --- the cache --------------------------------------------------------------------------------------------------

class _CachedProvider(similarity.SimilarityProvider):
    """A stand-in for the local model provider: a dense vector, cached, and a cosine that is the only way to match."""

    name = "fake-cached"
    model = "fake-v1"
    uses_cache = True

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        return [[1.0, 0.0] for _ in texts]

    def similarity(self, left: str, right: str) -> float:
        return 0.0


def test_a_cached_provider_merges_through_the_embedding_cache(tmp_path: Path) -> None:
    """`merge_run_findings` gets its vectors through `embed_with_cache`, so a cached provider fills the cache."""
    db_path, _repo_path = _seed(tmp_path)
    provider = _CachedProvider()
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="The retry loop swallows every exception", check_id="BUG-ERRORS",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, provider=provider
        )
        conn.commit()
        cached = [dict(row) for row in conn.execute("SELECT * FROM embedding_cache")]
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert result["provider"] == "fake-cached"
    # The provider's own `similarity` is 0.0: only the cached vectors' cosine could have matched the pair.
    assert len(cached) == 2 and {row["provider"] for row in cached} == {"fake-cached"}
    assert len(provider.calls) == 1 and len(provider.calls[0]) == 2


def test_a_registered_cached_provider_receives_the_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A later local provider is registered here and gets the connection it needs, with no other change."""
    db_path, _repo_path = _seed(tmp_path)
    provider = _CachedProvider()
    seen: list[Any] = []

    def factory(conn: Any) -> similarity.SimilarityProvider:
        seen.append(conn)
        return provider

    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", factory)
    with connect(db_path) as conn:
        embedding_settings.write_choice(conn, "local")
        conn.commit()
        chosen, notice = similarity.provider_for_choice("local", conn=conn)
        assert chosen is provider and notice == ""
        assert seen == [conn]
        chosen, notice = embedding_settings.provider_for_conn(conn)
        assert chosen is provider and notice == ""
        assert seen[-1] is conn


# --- the undo ---------------------------------------------------------------------------------------------------


def test_unmerge_splits_and_the_next_finalization_keeps_it_split(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
    document = finding_merge.unmerge_finding(db_path, "F-AGENT")
    assert document["restored"] == ["F-SEMGREP"]
    assert document["method"] == "family"
    rows = _rows(db_path)
    assert rows["F-AGENT"]["merge_method"] is None
    assert rows["F-AGENT"]["merged_sources_json"] is None
    assert rows["F-AGENT"]["tool_evidence_json"] is None  # its own evidence, restored
    assert rows["F-AGENT"]["evidence_class"] == "E2"
    assert rows["F-SEMGREP"]["lifecycle"] == "OPEN"
    assert rows["F-SEMGREP"]["merged_into_finding_id"] is None
    assert rows["F-SEMGREP"]["execution_eligible"] == 1
    with connect(db_path) as conn:
        splits = [dict(row) for row in conn.execute("SELECT * FROM finding_merge_splits")]
        aliases = [dict(row) for row in conn.execute("SELECT * FROM finding_aliases")]
    assert len(splits) == 1
    assert {splits[0]["finding_id_a"], splits[0]["finding_id_b"]} == {"F-AGENT", "F-SEMGREP"}
    # The restored finding's alias is gone; the survivor's own fingerprint stays as its alias.
    assert [(row["alias_fingerprint"], row["finding_id"]) for row in aliases] == [("fp-agent", "F-AGENT")]
    # The next finalization does not merge them again: the pair is recorded.
    with connect(db_path) as conn:
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 0
        conn.commit()
    assert _rows(db_path)["F-SEMGREP"]["lifecycle"] == "OPEN"


def test_unmerge_restores_each_sources_own_fields_after_a_nested_merge(tmp_path: Path) -> None:
    """A_new + T1, then A_new drifts into A_old: unmerging A_old gives each of the three its own fields back."""
    db_path, repo = _seed(tmp_path)
    old_repro = {"path": "tests/test_old.py", "hash": "a" * 64, "red": [], "green": []}
    new_repro = {"path": "tests/test_new.py", "hash": "b" * 64, "red": [], "green": []}
    tool_repro = {"path": "tests/test_tool.py", "hash": "c" * 64, "red": [], "green": []}
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        conn.execute("UPDATE findings SET created_at='2026-01-01 00:00:00' WHERE finding_id='F-OLD'")
        conn.execute("UPDATE findings SET repro_json=? WHERE finding_id='F-OLD'", (json.dumps(old_repro),))
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.execute("UPDATE findings SET repro_json=? WHERE finding_id='F-NEW'", (json.dumps(new_repro),))
        _insert_finding(
            conn, finding_id="F-T1", fingerprint="fp-t1",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            run_id=RUN2, evidence_class="E1",
            tool_evidence={**SEMGREP_EVIDENCE, "fingerprint": "fp-t1"},
        )
        conn.execute("UPDATE findings SET repro_json=? WHERE finding_id='F-T1'", (json.dumps(tool_repro),))
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["count"] == 2
    assert rows["F-NEW"]["merged_into_finding_id"] == "F-OLD"
    assert rows["F-T1"]["merged_into_finding_id"] == "F-OLD"
    assert rows["F-NEW"]["merge_method"] == "family"  # A_new was a survivor of its own merge
    assert rows["F-OLD"]["merge_method"] == "fingerprint_drift"
    # The survivor's row keeps its own repro; the merged-away sources keep theirs in the snapshot.
    assert json.loads(rows["F-OLD"]["repro_json"]) == old_repro
    # A_new's row holds the tool source its own merge joined, but its snapshot is the state before that merge: the
    # first snapshot a finding takes is the one kept, and a later merge never overwrites it.
    assert json.loads(rows["F-NEW"]["tool_evidence_json"])["tool"] == "semgrep"
    snapshot = {source["finding_id"]: source for source in finding_merge.merged_sources(rows["F-OLD"])}
    assert snapshot["F-NEW"]["tool_evidence_json"] is None
    assert snapshot["F-NEW"]["repro_json"] == json.dumps(new_repro)

    document = finding_merge.unmerge_finding(db_path, "F-OLD")

    assert document["restored"] == ["F-NEW", "F-T1"]
    rows = _rows(db_path)
    # A_old: its own fields, and the merge it was split from is gone.
    assert rows["F-OLD"]["merge_method"] is None
    assert rows["F-OLD"]["merged_sources_json"] is None
    assert rows["F-OLD"]["evidence_class"] == "E2"
    assert rows["F-OLD"]["tool_evidence_json"] is None
    assert rows["F-OLD"]["origin"] == "agent"
    assert json.loads(rows["F-OLD"]["repro_json"]) == old_repro
    # A_new: its own fields, and its own merge state is cleared because that merge is split here too.
    assert rows["F-NEW"]["merged_into_finding_id"] is None
    assert rows["F-NEW"]["merge_method"] is None
    assert rows["F-NEW"]["merged_sources_json"] is None
    assert rows["F-NEW"]["evidence_class"] == "E2"
    assert rows["F-NEW"]["tool_evidence_json"] is None
    assert rows["F-NEW"]["origin"] == "agent"
    assert json.loads(rows["F-NEW"]["repro_json"]) == new_repro
    # T1: its own tool source, and nothing of the merge it was folded into.
    assert rows["F-T1"]["merged_into_finding_id"] is None
    assert rows["F-T1"]["merge_method"] is None
    assert rows["F-T1"]["merged_sources_json"] is None
    assert rows["F-T1"]["evidence_class"] == "E1"
    assert json.loads(rows["F-T1"]["tool_evidence_json"])["tool"] == "semgrep"
    assert rows["F-T1"]["origin"] == "tool"
    assert json.loads(rows["F-T1"]["repro_json"]) == tool_repro
    # Every pair among the three is recorded, so the next finalization keeps them apart.
    with connect(db_path) as conn:
        splits = {
            frozenset((str(row["finding_id_a"]), str(row["finding_id_b"])))
            for row in conn.execute("SELECT * FROM finding_merge_splits")
        }
    assert splits == {
        frozenset(("F-OLD", "F-NEW")),
        frozenset(("F-OLD", "F-T1")),
        frozenset(("F-NEW", "F-T1")),
    }


def test_unmerge_refuses_a_finding_that_is_not_a_merge(tmp_path: Path) -> None:
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-PLAIN", fingerprint="fp-plain",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        conn.commit()
    with pytest.raises(ValueError, match="not a merge"):
        finding_merge.unmerge_finding(db_path, "F-PLAIN")
    with pytest.raises(ValueError, match="Unknown finding"):
        finding_merge.unmerge_finding(db_path, "F-MISSING")


# --- the reports ------------------------------------------------------------------------------------------------

def _merge_the_semgrep_pair(db_path: Path, repo: Path) -> None:
    """The phase 5 pair, merged: F-SEMGREP is archived into F-AGENT."""
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()


def test_the_sarif_export_carries_the_merge_method(tmp_path: Path) -> None:
    from agi_maestro import sarif

    db_path, repo = _seed(tmp_path)
    _merge_the_semgrep_pair(db_path, repo)
    document = sarif.build_sarif(db_path, RUN)
    by_id = {result["properties"]["finding_id"]: result for result in document["runs"][0]["results"]}
    assert by_id["F-AGENT"]["properties"]["merge_method"] == "family"
    assert "F-SEMGREP" not in by_id  # the merged-away row is not a result


def test_the_review_report_shows_the_merge(tmp_path: Path) -> None:
    from agi_maestro import review

    db_path, repo = _seed(tmp_path)
    _merge_the_semgrep_pair(db_path, repo)
    report = review.generate_review_report(
        db_path, project_key=PROJECT_KEY, run_id=RUN, output_path=tmp_path / "review.md"
    )
    assert "- **Merged:** `family`" in report
    assert "F-SEMGREP" in report  # the source the merge joined is named


def test_the_findings_listing_hides_a_merged_away_row(tmp_path: Path) -> None:
    from agi_maestro import review
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    db_path, repo = _seed(tmp_path)
    _merge_the_semgrep_pair(db_path, repo)
    rows = review.list_project_findings(
        db_path, project_key=PROJECT_KEY, run_id=RUN, include_dismissed=True
    )
    assert [row["finding_id"] for row in rows] == ["F-AGENT"]
    document = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path).call_tool(
        "agimaestro_list_findings", {"project_key": PROJECT_KEY, "all_runs": True}
    )
    assert [item["finding_id"] for item in document["findings"]] == ["F-AGENT"]


# --- the repair gates -------------------------------------------------------------------------------------------


def test_the_tool_recheck_runs_on_a_merged_e2_display_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        # The agent's check and the tool's differ, so the merge joins two families and the row's check is the agent's.
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-AUTHZ",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        merged = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT'").fetchone())
    assert merged["evidence_class"] == "E2"  # the display class is the agent's, not E1
    assert merged["check_id"] == "SEC-AUTHZ"
    assert finding_merge.is_tool_finding(merged) is True
    calls: list[dict[str, Any]] = []

    def fake_run_tool(spec: Any, worktree: Path, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.90.0", mode="path", hits=[]
        )

    monkeypatch.setattr(tool_runner, "run_tool", fake_run_tool)
    monkeypatch.setattr(tool_runner, "load_tools", lambda: {"semgrep": object()})
    result = repair.tool_recheck(repo, merged, db_path=db_path)
    assert result["status"] == repair.TOOL_RECHECK_PASSED
    # The tool's own check, not the row's: the merge joined two families.
    assert calls and calls[0]["checks"] == ["SEC-INJECTION"]


def test_the_tool_recheck_does_not_run_without_tool_evidence(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    finding = {
        "finding_id": "F-PLAIN",
        "project_key": PROJECT_KEY,
        "run_id": RUN,
        "fingerprint": "fp-plain",
        "check_id": "TEST-CI",
        "evidence_class": "E1",
        "tool_evidence_json": None,
    }
    result = repair.tool_recheck(repo, finding, db_path=db_path)
    assert result["status"] == repair.TOOL_RECHECK_NOT_APPLICABLE


def test_repro_first_is_possible_on_a_merged_finding_with_an_agent_source(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint="fp-semgrep",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        merged = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT'").fetchone())
        tool_only = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-SEMGREP'").fetchone())
    assert finding_merge.has_agent_e2_source(merged) is True
    assert finding_merge.has_agent_e2_source(tool_only) is False
    # The gate reads the source, not the class: the merged finding passes the class gate and stops at the next one.
    worker = repair.RepairWorker.__new__(repair.RepairWorker)
    worker.escalation = False
    worker._run_row = lambda: None  # type: ignore[method-assign]
    assert "not E2" not in worker._e3_eligibility(merged)["reason"]
    assert "not E2" in worker._e3_eligibility(tool_only)["reason"]


def test_the_tool_recheck_still_finds_a_merged_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The recheck reads the tool's own fingerprint from `tool_evidence_json`, not the merged row's fingerprint."""
    db_path, repo = _seed(tmp_path)
    hit = {
        "rule": "python.lang.security.audit.subprocess-shell-true",
        "message": "subprocess call with shell=True",
        "file": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "severity": "HIGH",
        "check_id": "SEC-INJECTION",
        "line_hash": "b" * 32,
    }
    fingerprint = tool_runner.hit_fingerprint(PROJECT_KEY, "semgrep", hit)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-AUTHZ",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint=fingerprint,
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence={**SEMGREP_EVIDENCE, "fingerprint": fingerprint},
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        merged = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-AGENT'").fetchone())
    assert merged["fingerprint"] == "fp-agent"  # the row's own fingerprint is the agent's
    assert json.loads(merged["tool_evidence_json"])["fingerprint"] == fingerprint
    monkeypatch.setattr(tool_runner, "run_tool", lambda spec, worktree, **kwargs: tool_runner.ToolResult(
        tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.90.0", mode="path", hits=[hit]
    ))
    monkeypatch.setattr(tool_runner, "load_tools", lambda: {"semgrep": object()})
    result = repair.tool_recheck(repo, merged, db_path=db_path)
    assert result["status"] == repair.TOOL_RECHECK_STILL_FINDS


def test_a_merged_finding_is_resolved_only_when_its_tool_no_longer_reports_the_hit(tmp_path: Path) -> None:
    """`_resolve_gone_tool_findings` reads the tool's check and fingerprint from the merged finding's evidence."""
    db_path, repo = _seed(tmp_path)
    hit = {
        "rule": "python.lang.security.audit.subprocess-shell-true",
        "message": "subprocess call with shell=True",
        "file": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "severity": "HIGH",
        "check_id": "SEC-INJECTION",
        "line_hash": "d" * 32,
    }
    fingerprint = tool_runner.hit_fingerprint(PROJECT_KEY, "semgrep", hit)
    with connect(db_path) as conn:
        # The agent's check and the tool's differ, so the merge joins two families and the row keeps the agent's.
        _insert_finding(
            conn, finding_id="F-AGENT", fingerprint="fp-agent",
            title="Command injection through shell=True in run()", check_id="SEC-AUTHZ",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-SEMGREP", fingerprint=fingerprint,
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence={**SEMGREP_EVIDENCE, "fingerprint": fingerprint},
        )
        conn.commit()
        assert finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN, repo_path=repo
        )["count"] == 1
        conn.commit()
        _add_run(conn, RUN2)
        tool_runner.record_tool_runs(conn, run_id=RUN2, results=[tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.90.0", mode="path", hits=[hit],
        )])
        conn.commit()
        # The tool still reports the hit: the merged finding is refreshed, never resolved.
        assert tool_runner.upsert_tool_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, verification_run_id="VRUN-2",
            snapshot_id=None, base_commit_sha=None,
        ) == ["F-AGENT"]
        conn.commit()
        assert _rows(db_path)["F-AGENT"]["lifecycle"] == "OPEN"
        _add_run(conn, RUN3)
        tool_runner.record_tool_runs(conn, run_id=RUN3, results=[tool_runner.ToolResult(
            tool="semgrep", check_id="SEC-INJECTION", status="RAN", version="1.90.0", mode="path", hits=[],
        )])
        conn.commit()
        assert tool_runner.upsert_tool_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN3, verification_run_id="VRUN-3",
            snapshot_id=None, base_commit_sha=None,
        ) == []
        conn.commit()
        history = [dict(row) for row in conn.execute("SELECT * FROM finding_history WHERE finding_id='F-AGENT'")]
    rows = _rows(db_path)
    assert rows["F-AGENT"]["lifecycle"] == "RESOLVED"
    assert rows["F-SEMGREP"]["lifecycle"] == "ARCHIVED"
    assert any(row["reason"] == "TOOL_HIT_GONE" for row in history)


# --- the human-only commands ------------------------------------------------------------------------------------


def test_embeddings_set_refuses_without_a_tty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["embeddings", "set"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()


def test_embeddings_set_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["embeddings", "set"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()


def test_findings_unmerge_refuses_without_a_tty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["findings", "unmerge", "F-1"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()


def test_findings_unmerge_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["findings", "unmerge", "F-1"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()


def test_an_unanswered_choice_is_deterministic_with_the_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["embeddings", "show", "--json"])
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert document["choice"] == "deterministic"
    assert document["answered"] is False
    assert document["provider"] == "deterministic"
    assert document["model"] == similarity.DETERMINISTIC_MODEL
    assert "agimaestro embeddings set" in document["notice"]


def test_a_recorded_local_choice_without_a_runtime_falls_back_with_the_reason(tmp_path: Path) -> None:
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        embedding_settings.write_choice(conn, "local")
        conn.commit()
        document = embedding_settings.choice_document(conn)
    assert document["choice"] == "local"
    assert document["answered"] is True
    assert document["provider"] == "deterministic"
    assert document["notice"] == local_models.RUNTIME_MISSING_REASON
    assert document["reason"] == local_models.RUNTIME_MISSING_REASON


def test_a_recorded_deterministic_choice_has_no_notice(tmp_path: Path) -> None:
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        embedding_settings.write_choice(conn, "deterministic")
        conn.commit()
        document = embedding_settings.choice_document(conn)
    assert document["choice"] == "deterministic"
    assert document["answered"] is True
    assert document["notice"] == ""


def test_an_unknown_stored_choice_reads_as_unanswered(tmp_path: Path) -> None:
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO app_settings(setting_key, setting_value) VALUES('embedding_provider', 'nope')"
        )
        conn.commit()
        assert embedding_settings.read_choice(conn) is None
        assert embedding_settings.choice_document(conn)["answered"] is False
        with pytest.raises(ValueError, match="must be one of"):
            embedding_settings.write_choice(conn, "nope")
        # `remote` is a known choice since ADR 0021 §1: the owner's own, never the program's.
        assert embedding_settings.write_choice(conn, "remote") == "remote"
        assert embedding_settings.read_choice(conn) == "remote"


def test_the_status_document_carries_the_choice(tmp_path: Path) -> None:
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    db_path, _repo_path = _seed(tmp_path)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    document = dispatcher.call_tool("agimaestro_get_status", {})
    assert document["embeddings"]["choice"] == "deterministic"
    assert document["embeddings"]["answered"] is False
    assert "agimaestro embeddings set" in document["embeddings"]["notice"]


# --- the migration ----------------------------------------------------------------------------------------------


def test_the_migration_creates_the_merge_tables_and_columns(tmp_path: Path) -> None:
    db_path, _repo_path = _seed(tmp_path)
    assert schema_version(db_path) == SCHEMA_VERSION
    with connect(db_path) as conn:
        columns = {str(row["name"]) for row in conn.execute("PRAGMA table_info(findings)")}
        tables = {
            str(row["name"])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        cache_columns = {str(row["name"]) for row in conn.execute("PRAGMA table_info(embedding_cache)")}
    assert {"merge_method", "merged_sources_json", "merged_into_finding_id", "origin"} <= columns
    assert {"finding_aliases", "finding_merge_splits", "embedding_cache", "app_settings"} <= tables
    assert {"provider", "model", "text_hash", "vector_json", "dimensions", "created_at"} <= cache_columns


def test_migration_35_backfills_the_origin_of_a_v34_database(tmp_path: Path) -> None:
    """A v34 database's tool rows become `tool`; a merged agent survivor keeps `agent` (ADR 0016 §4)."""
    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-TOOL", fingerprint="fp-tool",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True",
            check_id="SEC-INJECTION", file_path="src/app.py", line_start=5, line_end=5,
            evidence_class="E1", tool_evidence=SEMGREP_EVIDENCE,
        )
        _insert_finding(
            conn, finding_id="F-TOOL-ARCHIVED", fingerprint="fp-tool-archived",
            title="excessive-permissions: workflow does not set permissions",
            check_id="INFRA-CI-SECURITY", file_path=WORKFLOW_PATH, line_start=6, line_end=7,
            evidence_class="E1", tool_evidence=ZIZMOR_EVIDENCE, lifecycle="ARCHIVED",
        )
        _insert_finding(
            conn, finding_id="F-MERGED", fingerprint="fp-merged",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _insert_finding(
            conn, finding_id="F-PLAIN", fingerprint="fp-plain",
            title="The retry loop swallows every exception", check_id="BUG-ERRORS",
            file_path="src/app.py", line_start=9, line_end=10,
        )
        # The merged survivor holds a tool source and its flattened sources: its own source was the agent's.
        conn.execute(
            "UPDATE findings SET tool_evidence_json=?, merged_sources_json=? WHERE finding_id='F-MERGED'",
            (
                json.dumps(SEMGREP_EVIDENCE),
                json.dumps([{"finding_id": "F-MERGED"}, {"finding_id": "F-TOOL"}]),
            ),
        )
        # A v34 database: the column did not exist yet.
        conn.execute("ALTER TABLE findings DROP COLUMN origin")
        conn.execute("PRAGMA user_version = 34")
        conn.commit()
    assert schema_version(db_path) == 34

    out = initialize(db_path, backup=False)

    # Migration 35 runs first (later migrations may follow it).
    assert [migration["version"] for migration in out["applied"]][0] == 35
    with connect(db_path) as conn:
        origins = {
            str(row["finding_id"]): str(row["origin"])
            for row in conn.execute("SELECT finding_id, origin FROM findings")
        }
    assert origins == {
        "F-TOOL": "tool",
        "F-TOOL-ARCHIVED": "tool",
        "F-MERGED": "agent",
        "F-PLAIN": "agent",
    }
    assert schema_version(db_path) == SCHEMA_VERSION


# --- the retention ----------------------------------------------------------------------------------------------

def test_maintenance_prunes_the_embedding_cache(tmp_path: Path) -> None:
    """`maintenance prune` removes the cached vectors older than `[retention] record_days` (ADR 0016 §4)."""
    from datetime import datetime, timezone

    from agi_maestro import maintenance

    db_path, _repo_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO embedding_cache(provider, model, text_hash, vector_json, dimensions, created_at)
               VALUES('fake-cached', 'fake-v1', ?, '[1.0]', 1, '2020-01-01 00:00:00')""",
            ("a" * 64,),
        )
        conn.execute(
            """INSERT INTO embedding_cache(provider, model, text_hash, vector_json, dimensions)
               VALUES('fake-cached', 'fake-v1', ?, '[1.0]', 1)""",
            ("b" * 64,),
        )
        conn.commit()
    document = maintenance.prune(
        db_path, tmp_path, now=datetime.now(timezone.utc),
        config={"retention": {"record_days": 180}},
    )
    assert document["categories"]["embedding_cache"]["count"] == 1
    assert document["categories"]["embedding_cache"]["items"] == [
        {"table": "embedding_cache", "count": 1, "deleted": True}
    ]
    with connect(db_path) as conn:
        remaining = [str(row["text_hash"]) for row in conn.execute("SELECT * FROM embedding_cache")]
    assert remaining == ["b" * 64]


# --- the interactive commands -----------------------------------------------------------------------------------

def test_embeddings_set_records_the_local_answer_and_keeps_stdout_one_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The prompts go to stderr under `--json`, so stdout is exactly the one document."""
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: "yes")
    # Hermetic: the consent plan never reads this machine (memory, disk, a real Ollama): no runtime, no install
    # plan, and the registry's first model.
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (
        local_models.RuntimeStatus(present=False, reason=local_models.RUNTIME_MISSING_REASON), None,
        local_models.REGISTRY[0],
    ))

    cli.main()

    captured = capsys.readouterr()
    document = json.loads(captured.out)  # two documents on stdout would not parse as one
    assert document["choice"] == "local"
    # The local provider is not ready, and the document says why (nothing was installed).
    assert local_models.RUNTIME_MISSING_REASON in (document["notice"] or "") + " " + (document.get("reason") or "")
    assert "For your data's safety" in captured.err
    assert "A yes downloads:" in captured.err
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"


def test_embeddings_set_records_the_deterministic_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: "no")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["choice"] == "deterministic"
    assert document["answered"] is True and document["notice"] == ""
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "deterministic"


# --- a drift keeps the lineage of the run that saw the finding again, and reopens a decided finding ---------------


def _drift_pair(conn: Any, repo: Path, *, old_lifecycle: str, old_hashes: tuple[str, str],
                new_hashes: tuple[str, str]) -> None:
    """F-OLD of RUN (verified by VRUN-1) and F-NEW of RUN2 (verified by VRUN-2): the same defect, drifted."""
    _insert_finding(
        conn, finding_id="F-OLD", fingerprint="fp-old",
        title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
        file_path="src/app.py", line_start=4, line_end=5, lifecycle=old_lifecycle,
    )
    _add_run(conn, RUN2)
    _insert_finding(
        conn, finding_id="F-NEW", fingerprint="fp-new",
        title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
        file_path="src/app.py", line_start=6, line_end=7, run_id=RUN2,
    )
    for finding_id, vrun, run, hashes in (("F-OLD", "VRUN-1", RUN, old_hashes), ("F-NEW", "VRUN-2", RUN2, new_hashes)):
        conn.execute(
            """UPDATE findings SET verification_run_id=?, verified_by_run_id=?, verifier_conversation_id=?,
                      snapshot_id=?, base_commit_sha=?, evidence_hash=?, file_blob_hash=?,
                      evidence_validation_status='PASSED' WHERE finding_id=?""",
            (vrun, vrun, f"conv-{vrun}", f"SNAP-{run}", f"commit-{run}", hashes[0], hashes[1], finding_id),
        )


def test_a_drift_merge_moves_the_current_verification_lineage_onto_the_survivor(tmp_path: Path) -> None:
    """`authorize_execution` refuses a finding whose `verification_run_id` is not one of the run's own verification
    runs, so the survivor of a drift takes over the lineage and the location of the run that saw it again."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _drift_pair(conn, repo, old_lifecycle="OPEN", old_hashes=("ev-1", "blob-1"), new_hashes=("ev-1", "blob-1"))
        conn.execute(
            """INSERT INTO candidate_findings(candidate_id, candidate_finding_id, run_id, project_key, snapshot_id,
                      base_commit_sha, fingerprint, title, category, severity, confidence, evidence, impact,
                      recommendation, canonical_finding_id)
               VALUES('CAND-2', 'C-2', ?, ?, 'SNAP-RUN2', 'commit-2', 'fp-new', 't', 'security', 'HIGH', 'LIKELY',
                      'e', 'i', 'r', 'F-NEW')""",
            (RUN2, PROJECT_KEY),
        )
        conn.commit()
        result = finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
        canonical = conn.execute("SELECT canonical_finding_id FROM candidate_findings").fetchone()[0]
    survivor = _rows(db_path)["F-OLD"]
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert survivor["verification_run_id"] == "VRUN-2" and survivor["verified_by_run_id"] == "VRUN-2"
    assert survivor["verifier_conversation_id"] == "conv-VRUN-2"
    assert survivor["run_id"] == RUN2 and survivor["last_seen_run_id"] == RUN2
    assert survivor["snapshot_id"] == f"SNAP-{RUN2}" and survivor["base_commit_sha"] == f"commit-{RUN2}"
    assert (survivor["line_start"], survivor["line_end"]) == (6, 7)
    assert canonical == "F-OLD"  # the verification result is found through the survivor now


def test_a_drift_onto_a_dismissed_finding_reopens_it_on_a_material_change(tmp_path: Path) -> None:
    """ADR 0016 §5: a dismissed finding whose file or evidence changed materially is a new finding, however the
    fingerprint matched."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _drift_pair(conn, repo, old_lifecycle="DISMISSED", old_hashes=("ev-1", "blob-1"),
                    new_hashes=("ev-2", "blob-2"))
        conn.commit()
        result = finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
        history = [str(row["reason"]) for row in conn.execute("SELECT reason FROM finding_history WHERE finding_id='F-OLD'")]
    survivor = _rows(db_path)["F-OLD"]
    assert result["reopened_material_change"] == ["F-OLD"]
    assert survivor["lifecycle"] == "OPEN" and survivor["execution_eligible"] == 1
    assert "DISMISSED_REOPENED_MATERIAL_CHANGE" in history


def test_a_drift_onto_a_suppressed_finding_reopens_it_on_a_material_change(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _drift_pair(conn, repo, old_lifecycle="SUPPRESSED", old_hashes=("ev-1", "blob-1"),
                    new_hashes=("ev-1", "blob-2"))
        conn.commit()
        result = finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
        history = [str(row["reason"]) for row in conn.execute("SELECT reason FROM finding_history WHERE finding_id='F-OLD'")]
    assert result["reopened_material_change"] == ["F-OLD"]
    assert _rows(db_path)["F-OLD"]["lifecycle"] == "OPEN"
    assert "SUPPRESSED_REOPENED_MATERIAL_CHANGE" in history


def test_a_drift_onto_a_dismissed_finding_without_a_material_change_keeps_the_decision(tmp_path: Path) -> None:
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _drift_pair(conn, repo, old_lifecycle="DISMISSED", old_hashes=("ev-1", "blob-1"),
                    new_hashes=("ev-1", "blob-1"))
        conn.commit()
        result = finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
    assert result["reopened_material_change"] == []
    assert _rows(db_path)["F-OLD"]["lifecycle"] == "DISMISSED"


# --- a drift onto an OPEN finding takes its eligibility with the rest of the lineage (ADR 0016 §4) --------------------

@pytest.mark.parametrize(("before", "after"), [(1, 0), (0, 1)])
def test_a_drift_onto_an_open_finding_moves_its_execution_eligibility(
    tmp_path: Path, before: int, after: int
) -> None:
    """The lineage moved to the new run, so its verdict is what authorizes the fix, and eligibility must move too.

    Left behind, a finding that was safe and no longer is kept ``execution_eligible=1`` and ``authorize_execution``
    refused it at the end of the flow, while one that became safe stayed 0 and could never be fixed.
    """
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, execution_eligible=before,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2, execution_eligible=after,
        )
        # The new run verified it: that is what moves the lineage (and, with it, the eligibility) onto the survivor.
        conn.execute("UPDATE findings SET verification_run_id='VRUN-2' WHERE finding_id='F-NEW'")
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo
        )
        conn.commit()
    rows = _rows(db_path)
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert rows["F-OLD"]["run_id"] == RUN2  # the rest of the lineage moved, as it always did
    assert rows["F-OLD"]["lifecycle"] == "OPEN"
    assert rows["F-OLD"]["execution_eligible"] == after


def test_a_drift_onto_a_finding_a_decision_keeps_closed_stays_not_eligible(tmp_path: Path) -> None:
    """The user's dismissal keeps the row closed, and a closed row is never made eligible by a later run."""
    db_path, repo = _seed(tmp_path)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, lifecycle="DISMISSED", execution_eligible=0,
        )
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, note, actor) VALUES(?,?,?,?,?)",
            ("F-OLD", RUN, "DISMISS", "Accepted risk for now", "user"),
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="Command injection in run() through shell=True", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2, execution_eligible=1,
        )
        conn.commit()
        finding_merge.merge_run_findings(conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo)
        conn.commit()
    rows = _rows(db_path)
    assert rows["F-OLD"]["lifecycle"] == "DISMISSED" and rows["F-OLD"]["execution_eligible"] == 0
