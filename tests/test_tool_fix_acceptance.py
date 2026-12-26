"""The E1 fix acceptance in the repair loop (ADR 0014 §3, step 5c).

A tool finding is applicable because the repair loop re-runs the tool that found it on the fixed worktree: the
finding's own hit must be gone and the same rule must have no new hit. A tool that did not run is a failure, never a
pass. The tests here cover the helper (``repair.tool_recheck``), the step in the cycle, the upsert and migration 19,
the auto-approval policy, the report and the repair prompt.

Every tool call is faked through ``ci_check.RUN`` (the seam ``tests/test_tool_runner.py`` uses), and every model call
and test run is faked through the repair loop's own fixtures, so no test starts Docker, a tool binary or an agent CLI.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy as ap  # noqa: E402
from agi_maestro import ci_check, repair, tool_runner  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from agi_maestro.executor import (  # noqa: E402
    start_isolated_execution,
    update_finding_execution_step,
    verify_red_team_diff,
)
from agi_maestro.repair import (  # noqa: E402
    REMOVED_SECRET_LINE,
    TOOL_RECHECK_NEW_HIT,
    TOOL_RECHECK_NOT_APPLICABLE,
    TOOL_RECHECK_PASSED,
    TOOL_RECHECK_STILL_FINDS,
    TOOL_RECHECK_UNVERIFIED,
    _recorded_tool_hits,
    allowed_files,
    build_diff_review_prompt,
    build_repair_prompt,
    tool_recheck,
)
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from agi_maestro.review import SECRET_ROTATION_NOTE, generate_review_report  # noqa: E402
from agi_maestro.tool_runner import (  # noqa: E402
    ToolResult,
    hit_fingerprint,
    secret_fingerprint,
)
from test_repair_loop import (  # noqa: E402
    FakeTests,
    FakeWriter,
    _finding,
    _fix_calculator,
    _one,
    _passed,
    _prepare,
    _run,
)
from test_tool_runner import (  # noqa: E402
    FakeRunner,
    _db,
    _findings,
    _record,
    _repo,
    _run_row,
    _tool_of,
    no_binaries,
    use_tools,
)

PROJECT_KEY = "p"
CALC_PROJECT_KEY = "calc"
SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
OTHER_SECRET = "sk_live_9zYx8WvU7tSr6QpO5nMl4KjI"
RULE = "generic-api-key"
TOOL = "gitleaks"
TOOL_VERSION = "8.30.1"


# --- fakes and fixtures -----------------------------------------------------------------------------------------


class ScriptedRunner(FakeRunner):
    """A ``FakeRunner`` whose output for a tool changes per call: the base run, then each recheck.

    ``use_tools`` installs one fixed output per tool; the repair cycle re-runs the tool once per attempt, so a test
    that wants the first recheck to fail and the second to pass needs a different answer each time.
    """

    def __init__(self, script: dict[str, list[str]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.script = {tool: list(outputs) for tool, outputs in script.items()}

    def __call__(
        self, cmd: list[str], *, timeout: float = 60, cwd: str | None = None
    ) -> Any:
        tool = _tool_of(cmd)
        # The image presence probe (`docker image inspect`) is not a run: it must not consume a scripted output.
        if tool is not None and "inspect" not in cmd and self.script.get(tool):
            self.outputs[tool] = self.script[tool].pop(0)
        return super().__call__(cmd, timeout=timeout, cwd=cwd)


def _gitleaks_json(*, line: int, secret: str, path: str = "calculator.py") -> str:
    """One gitleaks hit in the shape 8.30.1 emits, with the fields the parser reads."""
    return json.dumps([
        {
            "RuleID": RULE,
            "Description": "Generic API Key",
            "StartLine": line,
            "EndLine": line,
            "StartColumn": 15,
            "EndColumn": 55,
            "Match": f'api_key = "{secret}"',
            "Secret": secret,
            "File": path,
            "SymlinkFile": "",
            "Commit": "",
            "Entropy": 4.2,
            "Author": "",
            "Email": "",
            "Date": "",
            "Message": "",
            "Tags": [],
            "Fingerprint": f"{path}:{RULE}:{line}",
        }
    ])


def _base_hit(
    *, project_key: str, line: int = 4, secret: str = SECRET, path: str = "calculator.py"
) -> dict[str, Any]:
    """The normalized hit the base run recorded: what ``upsert_tool_findings`` would have stored."""
    return {
        "rule": RULE,
        "file": path,
        "line_start": line,
        "line_end": line,
        "severity": "HIGH",
        "message": "Generic API Key",
        "masked": "sk…dc",
        "secret_fingerprint": secret_fingerprint(project_key, secret),
    }


def _tool_finding(
    *,
    project_key: str,
    fingerprint: str,
    run_id: str = "RUN-1",
    check_id: str = "SEC-SECRETS",
    tool: str = TOOL,
    version: str = TOOL_VERSION,
    rule: str = RULE,
    evidence_class: str = "E1",
) -> dict[str, Any]:
    """An E1 finding as ``upsert_tool_findings`` writes it, with the tool evidence the recheck reads."""
    return {
        "finding_id": "F-TOOL-1",
        "project_key": project_key,
        "run_id": run_id,
        "check_id": check_id,
        "evidence_class": evidence_class,
        "fingerprint": fingerprint,
        "tool_evidence_json": json.dumps({"tool": tool, "version": version, "rule": rule}),
    }


def _recheck_db(tmp_path: Path) -> tuple[Path, Path, dict[str, Any]]:
    """A repository, a database with the base tool run, and the E1 finding that run produced."""
    repo = _repo(tmp_path, {"calculator.py": "def divide(a, b):\n    return a / b\n"})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1")
    base = _base_hit(project_key=PROJECT_KEY)
    _record(db, "RUN-1", [
        ToolResult(
            tool=TOOL,
            check_id="SEC-SECRETS",
            status="RAN",
            mode="container",
            version=TOOL_VERSION,
            hits=[base],
        )
    ])
    finding = _tool_finding(
        project_key=PROJECT_KEY,
        fingerprint=hit_fingerprint(PROJECT_KEY, TOOL, base),
    )
    return repo, db, finding


def _make_tool_finding_row(
    db_path: Path,
    *,
    finding_id: str,
    fingerprint: str,
    base_hits: list[dict[str, Any]],
    check_id: str = "SEC-SECRETS",
    tool: str = TOOL,
    rule: str = RULE,
) -> None:
    """Turn a verified candidate into the E1 tool finding the tool path would have written.

    The execution, its approval and its ``finding_executions`` rows already name the finding, so the row is updated
    in place: the repair loop then loads exactly what ``upsert_tool_findings`` would have stored.
    """
    with connect(db_path) as conn:
        conn.execute(
            """UPDATE findings SET check_id=?, category='security', evidence_class='E1',
                   tool_evidence_json=?, fingerprint=?, subcategory=?, verifier_conversation_id=?,
                   verification_status='VERIFIED'
               WHERE finding_id=?""",
            (
                check_id,
                json.dumps({"tool": tool, "version": TOOL_VERSION, "rule": rule}),
                fingerprint,
                rule,
                f"control-plane:tool:{tool}",
                finding_id,
            ),
        )
        conn.execute(
            """INSERT INTO tool_runs(run_id, tool, check_id, status, mode, version, hits_json)
               VALUES('RUN-EXEC-1', ?, ?, 'RAN', 'container', ?, ?)
               ON CONFLICT(run_id, tool) DO UPDATE SET hits_json=excluded.hits_json""",
            (tool, check_id, TOOL_VERSION, json.dumps(base_hits)),
        )
        conn.commit()


def _attempts(db_path: Path, finding_id: str) -> list[dict[str, Any]]:
    """The finding's repair record's attempts, as the report and the tests read them."""
    row = _one(
        db_path,
        "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?",
        finding_id,
    )
    return json.loads(row[0]) if row is not None else []


# --- the helper: tool_recheck -----------------------------------------------------------------------------------


def test_the_recheck_passes_when_the_finding_is_gone(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={TOOL: "[]"})
    repo, db, finding = _recheck_db(tmp_path)

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_PASSED
    assert result["tool"] == TOOL
    assert result["version"] == TOOL_VERSION
    assert result["rule"] == RULE
    assert result["feedback"] == ""


def test_the_recheck_fails_when_the_tool_still_finds_the_hit(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={TOOL: _gitleaks_json(line=4, secret=SECRET)})
    repo, db, finding = _recheck_db(tmp_path)

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_STILL_FINDS
    # The feedback names the rule, the file and the line the tool still reports.
    assert RULE in result["feedback"]
    assert "calculator.py:4" in result["feedback"]
    assert "must be gone" in result["feedback"]


def test_the_recheck_fails_on_a_new_hit_of_the_same_rule(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    # The base run recorded the hit at line 4; the fix leaves a different secret at line 5.
    use_tools(outputs={TOOL: _gitleaks_json(line=5, secret=OTHER_SECRET)})
    repo, db, finding = _recheck_db(tmp_path)

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_NEW_HIT
    assert "calculator.py:5" in result["feedback"]
    assert "did not report before" in result["feedback"]


def test_the_recheck_fails_when_the_tool_is_not_available(
    use_tools: Any, no_binaries: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_tools(outputs={TOOL: "[]"})
    repo, db, finding = _recheck_db(tmp_path)
    # The suite's own guard: no tool runs at all, so the fix cannot be verified.
    monkeypatch.setenv(tool_runner.SKIP_TOOLS_ENV, "1")

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_UNVERIFIED
    assert "did not run" in result["feedback"]
    assert result["reason"]


def test_the_recheck_does_not_apply_to_a_finding_no_tool_found(tmp_path: Path) -> None:
    repo, db, finding = _recheck_db(tmp_path)

    # The sources decide, not the class (ADR 0016 §4): an agent finding without tool evidence has nothing to recheck.
    result = tool_recheck(repo, {**finding, "evidence_class": "E2", "tool_evidence_json": None}, db_path=db)

    assert result["status"] == TOOL_RECHECK_NOT_APPLICABLE


# --- the repair cycle -------------------------------------------------------------------------------------------


def test_a_failed_tool_recheck_is_rolled_back_and_fed_back_to_the_next_attempt(
    tmp_path: Path, use_tools: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo_dir, _base = _prepare(tmp_path, [_finding("F-TOOL-1", "calculator.py")])
    base = _base_hit(project_key=CALC_PROJECT_KEY)
    _make_tool_finding_row(
        db_path,
        finding_id="F-TOOL-1",
        fingerprint=hit_fingerprint(CALC_PROJECT_KEY, TOOL, base),
        base_hits=[base],
    )
    use_tools()
    # The first recheck still finds the hit; the second, after the writer's next edit, does not.
    runner = ScriptedRunner({TOOL: [_gitleaks_json(line=4, secret=SECRET), "[]"]})
    monkeypatch.setattr(ci_check, "RUN", runner)
    ci_check.reset_docker_runtime()
    writer = FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed(), _passed()])  # baseline, attempt 1, attempt 2

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-TOOL-1"]
    assert len(writer.calls) == 2
    feedback = writer.calls[1]["prompt"]
    assert RULE in feedback and "calculator.py:4" in feedback
    attempts = _attempts(db_path, "F-TOOL-1")
    assert [attempt["outcome"] for attempt in attempts] == [TOOL_RECHECK_STILL_FINDS, "VERIFIED"]
    assert attempts[0]["tool_recheck"] == TOOL_RECHECK_STILL_FINDS
    assert attempts[1]["tool_recheck"] == TOOL_RECHECK_PASSED


def test_a_finding_whose_tool_recheck_never_passes_is_not_verified(
    tmp_path: Path, use_tools: Any
) -> None:
    db_path, token, _repo_dir, _base = _prepare(tmp_path, [_finding("F-TOOL-1", "calculator.py")])
    base = _base_hit(project_key=CALC_PROJECT_KEY)
    _make_tool_finding_row(
        db_path,
        finding_id="F-TOOL-1",
        fingerprint=hit_fingerprint(CALC_PROJECT_KEY, TOOL, base),
        base_hits=[base],
    )
    use_tools(outputs={TOOL: _gitleaks_json(line=4, secret=SECRET)})
    # The executor may call the repair worker again after a give-up: every call gets the same fix.
    writer = FakeWriter([{"edit": _fix_calculator} for _ in range(6)])
    tests = FakeTests([_passed() for _ in range(12)])

    result = _run(
        tmp_path,
        db_path,
        token,
        writer=writer,
        tests=tests,
        settings=RepairSettings(max_attempts=1, escalate="never"),
    )

    assert result["status"] == "ROLLED_BACK"
    assert result["verified_finding_ids"] == []
    assert result["rolled_back_finding_ids"] == ["F-TOOL-1"]
    status = _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-TOOL-1'")[0]
    assert status != "VERIFIED"
    record = _one(
        db_path,
        "SELECT status FROM finding_repair_records WHERE finding_id='F-TOOL-1'",
    )
    assert record is not None and record[0] != "VERIFIED"
    attempts = _attempts(db_path, "F-TOOL-1")
    assert attempts and all(attempt["outcome"] == TOOL_RECHECK_STILL_FINDS for attempt in attempts)


def test_a_passing_tool_recheck_verifies_the_finding_and_the_report_says_so(
    tmp_path: Path, use_tools: Any
) -> None:
    db_path, token, _repo_dir, _base = _prepare(tmp_path, [_finding("F-TOOL-1", "calculator.py")])
    base = _base_hit(project_key=CALC_PROJECT_KEY)
    _make_tool_finding_row(
        db_path,
        finding_id="F-TOOL-1",
        fingerprint=hit_fingerprint(CALC_PROJECT_KEY, TOOL, base),
        base_hits=[base],
    )
    use_tools(outputs={TOOL: "[]"})
    writer = FakeWriter([{"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed()])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-TOOL-1"]
    attempts = _attempts(db_path, "F-TOOL-1")
    assert attempts[0]["outcome"] == "VERIFIED"
    assert attempts[0]["tool_recheck"] == TOOL_RECHECK_PASSED
    assert attempts[0]["tool_recheck_detail"]["tool"] == TOOL
    assert attempts[0]["tool_recheck_detail"]["version"] == TOOL_VERSION
    report = generate_review_report(db_path, project_key=CALC_PROJECT_KEY, run_id="RUN-EXEC-1")
    assert f"re-checked with `{TOOL}` `{TOOL_VERSION}`: gone" in report


def test_the_ci_finding_without_a_tool_does_not_call_the_recheck(
    tmp_path: Path, use_tools: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo_dir, _base = _prepare(tmp_path, [_finding("F-CI-1", "calculator.py")])
    # The CI finding's shape: E1, and no tool evidence (no tool found it).
    with connect(db_path) as conn:
        conn.execute(
            """UPDATE findings SET check_id='TEST-CI', category='tests', evidence_class='E1',
                   tool_evidence_json=NULL, subcategory='CI_MISSING'
               WHERE finding_id='F-CI-1'"""
        )
        conn.commit()
    use_tools(outputs={TOOL: _gitleaks_json(line=4, secret=SECRET)})
    calls: list[tuple[Any, ...]] = []

    def spy(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append((args, kwargs))
        return {
            "status": TOOL_RECHECK_NOT_APPLICABLE,
            "tool": "",
            "version": "",
            "rule": "",
            "reason": "",
            "feedback": "",
        }

    monkeypatch.setattr(repair, "tool_recheck", spy)
    writer = FakeWriter([{"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed()])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == ["F-CI-1"]
    assert calls == []
    attempts = _attempts(db_path, "F-CI-1")
    assert attempts[0]["outcome"] == "VERIFIED"
    assert "tool_recheck" not in attempts[0]


# --- the upsert and migration 19 --------------------------------------------------------------------------------


def test_upsert_tool_findings_sets_execution_eligible_one(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={TOOL: _gitleaks_json(line=3, secret=SECRET, path="src/app.py")})
    repo = _repo(tmp_path, {"src/app.py": f'API_KEY = "{SECRET}"\n'})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = tool_runner.run_tool(
        tool_runner.load_tools()[TOOL], repo, project_key=PROJECT_KEY
    )
    _record(db, "RUN-1", [result])

    with connect(db) as conn:
        ids = tool_runner.upsert_tool_findings(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id="RUN-1",
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha="abc",
        )
        conn.commit()

    findings = _findings(db)
    assert len(findings) == 1
    assert ids == [findings[0]["finding_id"]]
    assert findings[0]["evidence_class"] == "E1"
    assert findings[0]["lifecycle"] == "OPEN"
    assert findings[0]["execution_eligible"] == 1


def _insert_finding(
    conn: Any,
    *,
    finding_id: str,
    fingerprint: str,
    evidence_class: str = "E1",
    tool_evidence: bool = True,
    lifecycle: str = "OPEN",
    verification_status: str = "VERIFIED",
    execution_eligible: int = 0,
) -> None:
    """One finding row with the columns migration 19 reads, and nothing else."""
    conn.execute(
        """INSERT INTO findings(
               finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
               severity, confidence, evidence, impact, recommendation, lifecycle, verification_status,
               execution_eligible, tool_evidence_json
           ) VALUES(?, 'p', 'RUN-1', ?, ?, 'security', 'SEC-SECRETS', ?, 'HIGH', 'CONFIRMED', 'e', 'i', 'r',
                    ?, ?, ?, ?)""",
        (
            finding_id,
            fingerprint,
            f"Finding {finding_id}",
            evidence_class,
            lifecycle,
            verification_status,
            execution_eligible,
            json.dumps({"tool": TOOL, "rule": RULE}) if tool_evidence else None,
        ),
    )


def test_migration_19_flips_open_verified_e1_tool_rows_and_leaves_others_alone(
    tmp_path: Path,
) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('p', 'P', '/repo', 'ag')"""
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES('RUN-1', 'p', 'PREFLIGHT', 'abc', 'def')"""
        )
        _insert_finding(conn, finding_id="F-OPEN", fingerprint="fp-open")
        _insert_finding(conn, finding_id="F-ALREADY", fingerprint="fp-already", execution_eligible=1)
        _insert_finding(conn, finding_id="F-DISMISSED", fingerprint="fp-dismissed", lifecycle="DISMISSED")
        _insert_finding(conn, finding_id="F-RESOLVED", fingerprint="fp-resolved", lifecycle="RESOLVED")
        _insert_finding(
            conn, finding_id="F-CANDIDATE", fingerprint="fp-candidate", verification_status="CANDIDATE"
        )
        _insert_finding(conn, finding_id="F-E2", fingerprint="fp-e2", evidence_class="E2")
        _insert_finding(conn, finding_id="F-NO-TOOL", fingerprint="fp-no-tool", tool_evidence=False)
        conn.execute("PRAGMA user_version = 18")
        conn.commit()
    assert schema_version(db) == 18

    out = initialize(db, backup=False)

    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(19, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        flags = {
            str(row["finding_id"]): int(row["execution_eligible"])
            for row in conn.execute("SELECT finding_id, execution_eligible FROM findings")
        }
    assert flags == {
        "F-OPEN": 1,
        "F-ALREADY": 1,
        "F-DISMISSED": 0,
        "F-RESOLVED": 0,
        "F-CANDIDATE": 0,
        "F-E2": 0,
        "F-NO-TOOL": 0,
    }
    assert schema_version(db) == SCHEMA_VERSION  # every later migration runs on the same upgrade


# --- the auto-approval policy -----------------------------------------------------------------------------------


def _permissive_policy() -> dict[str, Any]:
    """A policy that would allow a MEDIUM finding of any check, so only the SEC-DEPS rule can refuse it."""
    return ap.validate_policy(
        {
            **ap.DEFAULT_POLICY,
            "allow_single_model_verification": True,
            "severities": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        }
    )


def _policy_finding(check_id: str) -> dict[str, Any]:
    return {
        "category": "security",
        "check_id": check_id,
        "evidence_class": "E1",
        "severity": "MEDIUM",
        "file_path": "requirements.txt",
        "model_independent": 1,
    }


def test_a_sec_deps_finding_is_never_eligible_for_auto_approval() -> None:
    violations = ap.finding_violations(_permissive_policy(), _policy_finding("SEC-DEPS"))

    assert violations == ["dependency upgrades need a terminal approval (ADR 0014 §3)"]


def test_another_tool_check_is_not_blocked_by_the_dependency_rule() -> None:
    assert ap.finding_violations(_permissive_policy(), _policy_finding("SEC-SECRETS")) == []


# --- the report -------------------------------------------------------------------------------------------------


def test_a_secret_finding_carries_the_revoke_and_rotate_note(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={TOOL: _gitleaks_json(line=3, secret=SECRET, path="src/app.py")})
    repo = _repo(tmp_path, {"src/app.py": f'API_KEY = "{SECRET}"\n'})
    db = _db(tmp_path, repo)
    _run_row(db)
    _record(db, "RUN-1", [
        tool_runner.run_tool(tool_runner.load_tools()[TOOL], repo, project_key=PROJECT_KEY)
    ])
    with connect(db) as conn:
        tool_runner.upsert_tool_findings(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id="RUN-1",
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha="abc",
        )
        conn.commit()

    report = generate_review_report(db, project_key=PROJECT_KEY, run_id="RUN-1")

    defects = report[report.index("## 2. Defects (E1-E3)"):report.index("## 3. Advisories (E4)")]
    assert "SEC-SECRETS" in defects
    assert SECRET_ROTATION_NOTE in defects
    assert "AGI Maestro never rewrites git history" in defects


def test_the_secret_note_stays_when_the_finding_is_resolved_by_a_fix(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={TOOL: _gitleaks_json(line=3, secret=SECRET, path="src/app.py")})
    repo = _repo(tmp_path, {"src/app.py": f'API_KEY = "{SECRET}"\n'})
    db = _db(tmp_path, repo)
    _run_row(db)
    _record(db, "RUN-1", [
        tool_runner.run_tool(tool_runner.load_tools()[TOOL], repo, project_key=PROJECT_KEY)
    ])
    with connect(db) as conn:
        tool_runner.upsert_tool_findings(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id="RUN-1",
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha="abc",
        )
        conn.execute("UPDATE findings SET lifecycle='RESOLVED'")
        conn.commit()

    report = generate_review_report(db, project_key=PROJECT_KEY, run_id="RUN-1")

    assert SECRET_ROTATION_NOTE in report


# --- the repair prompt ------------------------------------------------------------------------------------------


def _prompt(finding: dict[str, Any]) -> str:
    return build_repair_prompt(
        finding,
        worktree=Path("/repo"),
        allowed=["calculator.py"],
        manifest=["calculator.py"],
        feedback=None,
        attempt=1,
        max_attempts=2,
    )


def test_an_e1_finding_prompt_names_the_tool_and_the_recheck_rule() -> None:
    finding = _tool_finding(project_key=PROJECT_KEY, fingerprint="fp-tool-1")

    prompt = _prompt(finding)

    assert f"`{TOOL}`" in prompt
    assert f"`{RULE}`" in prompt
    assert "The program re-runs" in prompt
    assert "the finding must be gone and no new" in prompt
    # The finding block stays data, before the program's own RULES.
    assert prompt.index("DEFECT (verified") < prompt.index("RULES:") < prompt.index("The program re-runs")


def test_a_secret_finding_prompt_carries_the_secret_rules() -> None:
    finding = _tool_finding(project_key=PROJECT_KEY, fingerprint="fp-tool-1")

    prompt = _prompt(finding)

    assert "environment variable or a configuration file the code reads" in prompt
    assert "Never print, log or copy the secret value" in prompt
    assert "Do not rewrite git history" in prompt


def test_a_dependency_finding_prompt_carries_the_dependency_rules() -> None:
    finding = _tool_finding(
        project_key=PROJECT_KEY,
        fingerprint="fp-deps-1",
        check_id="SEC-DEPS",
        tool="osv-scanner",
        rule="PYSEC-2019-217",
    )

    prompt = _prompt(finding)

    assert "Upgrade to the lowest version that fixes the listed vulnerabilities" in prompt
    assert "Change only the dependency declaration and its lockfile" in prompt
    assert "`osv-scanner`" in prompt and "`PYSEC-2019-217`" in prompt


# --- step 5c review defect regressions --------------------------------------------------------------------------


def _git_head(repo_dir: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _ruff_json(entries: list[tuple[str, int, str, str]]) -> str:
    """Build ruff JSON output for ``(rel_path, line, code, message)`` tuples."""
    return json.dumps([
        {
            "cell": None,
            "code": code,
            "end_location": {"column": 10, "row": line},
            "filename": f"/src/{path}",
            "fix": None,
            "location": {"column": 1, "row": line},
            "message": message,
            "noqa_row": line,
            "url": f"https://docs.astral.sh/ruff/rules/{code.lower()}",
        }
        for path, line, code, message in entries
    ])


def test_chat_mode_verify_refuses_failing_recheck_and_commits_on_pass(
    tmp_path: Path, use_tools: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo_dir, base_commit = _prepare(tmp_path, [_finding("F-TOOL-1", "calculator.py")])
    base = _base_hit(project_key=CALC_PROJECT_KEY)
    _make_tool_finding_row(
        db_path,
        finding_id="F-TOOL-1",
        fingerprint=hit_fingerprint(CALC_PROJECT_KEY, TOOL, base),
        base_hits=[base],
    )
    use_tools()
    # First verify still finds the secret; second verify finds nothing.
    runner = ScriptedRunner({TOOL: [_gitleaks_json(line=4, secret=SECRET), "[]"]})
    monkeypatch.setattr(ci_check, "RUN", runner)
    ci_check.reset_docker_runtime()

    session = start_isolated_execution(
        db_path,
        project_key=CALC_PROJECT_KEY,
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        min_free_mb=1,
    )
    exec_id = str(session["exec_id"])
    worktree = Path(str(session["worktree_path"]))
    checkpoints = tmp_path / "checkpoints"

    began = update_finding_execution_step(
        db_path,
        project_key=CALC_PROJECT_KEY,
        exec_id=exec_id,
        finding_id="F-TOOL-1",
        action="begin",
        checkpoints_root=checkpoints,
    )
    assert began["status"] == "IN_PROGRESS"

    _fix_calculator(worktree)

    first = update_finding_execution_step(
        db_path,
        project_key=CALC_PROJECT_KEY,
        exec_id=exec_id,
        finding_id="F-TOOL-1",
        action="verify",
        happy_test_passed=True,
        adversarial_test_passed=True,
        red_team_passed=True,
        checkpoints_root=checkpoints,
    )
    assert first["status"] != "VERIFIED"
    assert TOOL_RECHECK_STILL_FINDS in str(first.get("error") or "")
    assert _git_head(worktree) == base_commit
    row_after_fail = _one(
        db_path,
        "SELECT status, commit_sha FROM finding_executions WHERE exec_id=? AND finding_id='F-TOOL-1'",
        exec_id,
    )
    assert row_after_fail[0] != "VERIFIED"
    assert row_after_fail[1] is None

    second = update_finding_execution_step(
        db_path,
        project_key=CALC_PROJECT_KEY,
        exec_id=exec_id,
        finding_id="F-TOOL-1",
        action="verify",
        happy_test_passed=True,
        adversarial_test_passed=True,
        red_team_passed=True,
        checkpoints_root=checkpoints,
    )
    assert second["status"] == "VERIFIED"
    assert second["commit"] and second["commit"] != base_commit
    assert _git_head(worktree) == second["commit"]
    row_after_pass = _one(
        db_path,
        "SELECT status, commit_sha FROM finding_executions WHERE exec_id=? AND finding_id='F-TOOL-1'",
        exec_id,
    )
    assert row_after_pass[0] == "VERIFIED"
    assert row_after_pass[1] == second["commit"]


def test_inline_suppression_marker_cannot_hide_secret_from_recheck(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    repo = _repo(
        tmp_path,
        {"calculator.py": f'import os\n\n\napi_key = "{SECRET}"  # gitleaks:allow\n'},
    )
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1")
    base = _base_hit(project_key=PROJECT_KEY, line=4, secret=SECRET, path="calculator.py")
    _record(db, "RUN-1", [
        ToolResult(
            tool=TOOL,
            check_id="SEC-SECRETS",
            status="RAN",
            mode="container",
            version=TOOL_VERSION,
            hits=[base],
        )
    ])
    finding = _tool_finding(
        project_key=PROJECT_KEY,
        fingerprint=hit_fingerprint(PROJECT_KEY, TOOL, base),
    )
    use_tools(outputs={TOOL: _gitleaks_json(line=4, secret=SECRET, path="calculator.py")})

    # Normal audit run filters the suppressed hit out, while keep_suppressed keeps it marked suppressed.
    spec = tool_runner.load_tools()[TOOL]
    audit_ran = tool_runner.run_tool(spec, repo, project_key=PROJECT_KEY)
    assert audit_ran.hits == []
    assert len(audit_ran.suppressed) == 1
    kept_ran = tool_runner.run_tool(spec, repo, project_key=PROJECT_KEY, keep_suppressed=True)
    assert len(kept_ran.hits) == 1
    assert kept_ran.hits[0].get("suppressed") is True

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_STILL_FINDS
    assert "suppression comment" in result["feedback"].lower()


def test_diff_scope_base_fingerprints_prevent_false_new_hit_on_out_of_diff_hit(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    repo = _repo(tmp_path, {"legacy.py": "import os\n", "changed.py": "import sys\n"})
    db = _db(tmp_path, repo)
    scope = {"scope": "diff", "base": "abc", "files": {"changed.py": [[1, 1]]}}
    _run_row(db, run_id="RUN-1", scope=scope)
    both_hits = _ruff_json([
        ("legacy.py", 1, "F401", "`os` imported but unused"),
        ("changed.py", 1, "F401", "`sys` imported but unused"),
    ])
    use_tools(outputs={"ruff": both_hits})
    spec = tool_runner.load_tools()["ruff"]
    ran = tool_runner.run_tool(spec, repo, project_key=PROJECT_KEY, scope=scope)
    assert len(ran.hits) == 1 and ran.hits[0]["file"] == "changed.py"
    assert len(ran.base_hits) == 2
    _record(db, "RUN-1", [ran])

    with connect(db) as conn:
        row = conn.execute(
            "SELECT hits_json, base_fingerprints_json FROM tool_runs WHERE run_id='RUN-1' AND tool='ruff'"
        ).fetchone()
    assert len(json.loads(row["hits_json"])) == 1
    assert len(json.loads(row["base_fingerprints_json"])) == 2

    finding = _tool_finding(
        project_key=PROJECT_KEY,
        fingerprint=hit_fingerprint(PROJECT_KEY, "ruff", ran.hits[0]),
        run_id="RUN-1",
        check_id="BUG-STATIC",
        tool="ruff",
        version=spec.version,
        rule="F401",
    )
    # Fix changed.py; the pre-existing out-of-diff hit in legacy.py remains when recheck runs full scope.
    (repo / "changed.py").write_text("x = 1\n", encoding="utf-8")
    use_tools(outputs={"ruff": _ruff_json([("legacy.py", 1, "F401", "`os` imported but unused")])})

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_PASSED


def test_recorded_tool_fallback_ignores_other_projects_runs(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    repo = _repo(tmp_path, {"calculator.py": "def divide(a, b):\n    return a / b\n"})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-P-1")
    with connect(db) as conn:
        # One active run per project: the earlier run is finished before the next one starts.
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE run_id='RUN-P-1'")
        conn.commit()
    _run_row(db, run_id="RUN-P-2")
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('other', 'Other', ?, 'ag-other')",
            (str(repo) + "-other",),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('RUN-OTHER-1', 'other', 'PREFLIGHT', 'abc', 'def')"
        )
        conn.commit()

    # Project 'p' had an earlier run with a pre-existing hit at line 10; RUN-P-2 has no tool_runs row.
    preexisting = _base_hit(project_key=PROJECT_KEY, line=10, secret=OTHER_SECRET)
    _record(db, "RUN-P-1", [
        ToolResult(
            tool=TOOL,
            check_id="SEC-SECRETS",
            status="RAN",
            mode="container",
            version=TOOL_VERSION,
            hits=[preexisting],
        )
    ])
    # Project 'other' ran gitleaks more recently with an empty hit set; fallback for 'p' must ignore it.
    _record(db, "RUN-OTHER-1", [
        ToolResult(
            tool=TOOL,
            check_id="SEC-SECRETS",
            status="RAN",
            mode="container",
            version=TOOL_VERSION,
            hits=[],
        )
    ])
    own_hit = _base_hit(project_key=PROJECT_KEY, line=4, secret=SECRET)
    finding = _tool_finding(
        project_key=PROJECT_KEY,
        fingerprint=hit_fingerprint(PROJECT_KEY, TOOL, own_hit),
        run_id="RUN-P-2",
    )
    use_tools(outputs={TOOL: _gitleaks_json(line=10, secret=OTHER_SECRET)})

    result = tool_recheck(repo, finding, db_path=db)

    assert result["status"] == TOOL_RECHECK_PASSED
    # A project with no recorded tool_runs of its own must not read another project's hits either.
    assert _recorded_tool_hits(db, {"run_id": "RUN-NONE"}, TOOL, project_key="unseen") == []


def test_diff_review_prompt_withholds_removed_secret_value(tmp_path: Path) -> None:
    custom_secret = "custom-nonpattern-secret-value-9f8e7d6c"
    finding = {
        **_tool_finding(project_key=PROJECT_KEY, fingerprint="fp-secret-1"),
        "file_path": "config.py",
    }
    raw_diff = (
        "diff --git a/config.py b/config.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,3 +1,3 @@\n"
        " import os\n"
        f'-API_KEY = "{SECRET}"\n'
        f'-CUSTOM_TOKEN = "{custom_secret}"\n'
        '+API_KEY = os.environ["API_KEY"]\n'
        '+CUSTOM_TOKEN = os.environ["CUSTOM_TOKEN"]\n'
    )

    prompt = build_diff_review_prompt(
        finding,
        worktree=tmp_path,
        diff=raw_diff,
        files={"config.py": 'import os\nAPI_KEY = os.environ["API_KEY"]\n'},
        baseline=None,
        after=None,
        writer="vibe:glm-5-3",
    )

    assert SECRET not in prompt
    assert custom_secret not in prompt
    assert f"-{REMOVED_SECRET_LINE}" in prompt
    assert "--- a/config.py" in prompt


def test_sec_deps_diff_policy_allows_companion_declaration_and_rejects_unrelated_file(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "deps_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)

    (repo / "package.json").write_text('{"name": "demo", "dependencies": {"lodash": "4.17.20"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text('{"name": "demo", "lockfileVersion": 3, "version": "1.0.0"}\n', encoding="utf-8")
    (repo / "app.js").write_text("console.log('hi');\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)

    before_snapshot = {
        name: (repo / name).read_bytes()
        for name in ("package.json", "package-lock.json", "app.js")
    }
    finding = {
        **_tool_finding(
            project_key=PROJECT_KEY,
            fingerprint="fp-deps-1",
            check_id="SEC-DEPS",
            tool="osv-scanner",
            rule="GHSA-xxxx",
        ),
        "file_path": "package-lock.json",
    }

    assert allowed_files(finding, worktree=repo) == ["package-lock.json", "package.json"]

    (repo / "package.json").write_text('{"name": "demo", "dependencies": {"lodash": "4.17.21"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text('{"name": "demo", "lockfileVersion": 3, "version": "1.0.1"}\n', encoding="utf-8")
    after_ok = {
        name: (repo / name).read_bytes()
        for name in ("package.json", "package-lock.json", "app.js")
    }

    ok_check = verify_red_team_diff(
        repo,
        before_snapshot=before_snapshot,
        after_snapshot=after_ok,
        finding=finding,
    )
    assert ok_check["passed"] is True
    assert ok_check["changed_files"] == ["package-lock.json", "package.json"]

    (repo / "app.js").write_text("console.log('unrelated');\n", encoding="utf-8")
    after_bad = {
        name: (repo / name).read_bytes()
        for name in ("package.json", "package-lock.json", "app.js")
    }

    bad_check = verify_red_team_diff(
        repo,
        before_snapshot=before_snapshot,
        after_snapshot=after_bad,
        finding=finding,
    )
    assert bad_check["passed"] is False
    assert "app.js" in bad_check["notes"]
