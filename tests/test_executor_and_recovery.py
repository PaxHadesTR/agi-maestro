from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest


from agi_maestro.db import (
    authorize_execution,
    connect,
    ingest_findings,
    initialize,
    save_decisions,
)
from agi_maestro import executor, recovery
from agi_maestro.executor import execute_approved_findings
from agi_maestro.recovery import (
    check_disk_space,
    compute_repo_fingerprint,
    detect_moved_repositories,
    detect_project_id_for_path,
)
from agi_maestro.verification import finalize_verified_report, submit_verification_results


def _create_isolated_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Auditor Test"], check=True, capture_output=True)

    (repo_dir / "calculator.py").write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n\ndef divide(a: float, b: float) -> float:\n    return a / b\n",
        encoding="utf-8",
    )
    (repo_dir / "formatter.py").write_text(
        "def greet(name: str) -> str:\n    return f'Hello, {name}'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "initial commit"], check=True, capture_output=True)
    head = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return head


def _branch_file(repo: Path, branch: str, rel_path: str) -> str:
    """A file as the delivered review branch holds it: the worktree is gone once the branch exists."""
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{rel_path}"], check=True, capture_output=True, text=True
    ).stdout


def _setup_project_with_findings(
    tmp_path: Path,
    repo_dir: Path,
    head_commit: str,
    findings_list: list[dict[str, Any]],
) -> tuple[Path, str]:
    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    fp = compute_repo_fingerprint(repo_dir)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(
                project_key, display_name, repo_path, antigravity_project_id,
                repo_fingerprint, min_free_mb
            ) VALUES('calc', 'Calculator Repo', ?, 'proj-calc-1', ?, 1)""",
            (str(repo_dir), fp),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES('RUN-EXEC-1', 'calc', 'DISPATCHED', ?, 'tree-clean')""",
            (head_commit,),
        )
        conn.commit()

    stats = ingest_findings(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        findings=findings_list,
        report_dir=tmp_path / "reports",
        repo_path=repo_dir,
    )
    vrun_id = stats["verification_run_id"]
    v_results = []
    for f in findings_list:
        file_lines = (repo_dir / f["file_path"]).read_text(encoding="utf-8").splitlines()
        slice_text = "\n".join(file_lines[int(f["line_start"]) - 1 : int(f["line_end"])]).strip()
        excerpt = f["evidence"] if f["evidence"] in slice_text else slice_text
        v_results.append(
            {
                "candidate_finding_id": f["finding_id"],
                "verdict": "CONFIRMED",
                "verified_severity": f["severity"],
                "verified_confidence": f["confidence"],
                "technical_rationale": "Independently verified against repository snapshot.",
                "source_evidence": {
                    "file_path": f["file_path"],
                    "line_start": f["line_start"],
                    "line_end": f["line_end"],
                    "symbol": f["symbol"],
                    "evidence_excerpt": excerpt,
                },
                "remediation_review": "Proposed remediation is safe.",
                "remediation_safe": True,
                "acceptance_criteria": "Unit and adversarial tests pass in isolated worktree.",
            }
        )
    submit_verification_results(
        db_path,
        audit_run_id="RUN-EXEC-1",
        verification_run_id=vrun_id,
        verifier_conversation_id="conv-verifier-exec-001",
        verification_results=v_results,
    )
    finalize_verified_report(
        db_path,
        audit_run_id="RUN-EXEC-1",
        verification_run_id=vrun_id,
    )
    decisions = [{"finding_id": f["finding_id"], "decision": "APPLY"} for f in findings_list]
    save_decisions(db_path, project_key="calc", run_id="RUN-EXEC-1", decisions=decisions)
    auth = authorize_execution(
        db_path,
        project_key="calc",
        run_id="RUN-EXEC-1",
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    )
    return db_path, auth["approval_token"]


def test_isolated_worktree_excludes_secrets_repairs_within_bound_and_rolls_back_failed_finding(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)

    # Create untracked secret files and node_modules in main repo -> must NEVER be copied to worktree
    (repo_dir / ".env").write_text("SECRET_KEY=never_copy_me\n", encoding="utf-8")
    (repo_dir / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    (repo_dir / "local.db").write_bytes(b"sqlite3-dummy")
    (repo_dir / "node_modules" / "pkg").mkdir(parents=True)
    (repo_dir / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;", encoding="utf-8")

    findings = [
        {
            "finding_id": "F-CALC-1",
            "fingerprint": "fp-calc-zero-div",
            "title": "ZeroDivisionError in divide",
            "category": "V3",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "calculator.py",
            "symbol": "divide",
            "line_start": 4,
            "line_end": 5,
            "evidence": "return a / b",
            "impact": "Unhandled ZeroDivisionError crash",
            "recommendation": "Raise ValueError when b == 0",
        },
        {
            "finding_id": "F-FMT-2",
            "fingerprint": "fp-fmt-strip",
            "title": "Unstripped name in greet",
            "category": "V7",
            "severity": "HIGH",
            "confidence": "LIKELY",
            "file_path": "formatter.py",
            "symbol": "greet",
            "line_start": 1,
            "line_end": 2,
            "evidence": "return f'Hello, {name}'",
            "impact": "Formatting glitch",
            "recommendation": "Strip name before formatting",
        },
    ]

    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)

    # Remediation callback:
    # - F-CALC-1 fails on attempt 0 (doesn't guard b==0), succeeds on repair attempt 1!
    # - F-FMT-2 adds a forbidden raw `print()` on all attempts (0, 1, 2) -> fails red-team check and gets rolled back after 2 repair attempts!
    def remediation_fn(wt_path: Path, finding: dict[str, Any], attempt: int) -> None:
        if finding["finding_id"] == "F-CALC-1":
            if attempt == 0:
                # Incomplete fix on attempt 0 (adversarial test will fail)
                (wt_path / "calculator.py").write_text(
                    "import logging\nlogger = logging.getLogger(__name__)\n\ndef divide(a: float, b: float) -> float:\n    logger.info('dividing')\n    return a / b\n",
                    encoding="utf-8",
                )
            else:
                # Valid fix on repair attempt 1
                (wt_path / "calculator.py").write_text(
                    "import logging\nlogger = logging.getLogger(__name__)\n\ndef divide(a: float, b: float) -> float:\n    if b == 0:\n        raise ValueError('divisor cannot be zero')\n    return a / b\n",
                    encoding="utf-8",
                )
        elif finding["finding_id"] == "F-FMT-2":
            # Adds raw print() on every attempt -> red-team verifier must reject all 3 tries (attempt 0 + 2 repairs)
            (wt_path / "formatter.py").write_text(
                "def greet(name: str) -> str:\n    print('DEBUG GREET')\n    return f'Hello, {name.strip()}'\n",
                encoding="utf-8",
            )

    def happy_test_fn(wt_path: Path, finding: dict[str, Any], attempt: int) -> tuple[bool, str]:
        if finding["finding_id"] == "F-CALC-1":
            ns: dict[str, Any] = {}
            exec((wt_path / "calculator.py").read_text(encoding="utf-8"), ns)
            ok = ns["divide"](10, 2) == 5.0
            return ok, "happy path 10/2 == 5.0"
        return True, "happy path ok"

    def adversarial_test_fn(wt_path: Path, finding: dict[str, Any], attempt: int) -> tuple[bool, str]:
        if finding["finding_id"] == "F-CALC-1":
            ns: dict[str, Any] = {}
            exec((wt_path / "calculator.py").read_text(encoding="utf-8"), ns)
            try:
                ns["divide"](10, 0)
                return False, "Expected ValueError on divide by zero"
            except ValueError:
                return True, "Raised ValueError on divide by zero"
            except ZeroDivisionError:
                return False, "Unhandled ZeroDivisionError"
        return True, "adversarial ok"

    result = execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=remediation_fn,
        happy_test_fn=happy_test_fn,
        adversarial_test_fn=adversarial_test_fn,
        integration_test_fn=lambda wt: (True, "Integration suite green"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )

    assert result["status"] == "PARTIAL"
    assert result["verified_finding_ids"] == ["F-CALC-1"]
    assert result["rolled_back_finding_ids"] == ["F-FMT-2"]

    # The verified fix is delivered on a local review branch and the isolated worktree is gone (ADR 0012 §8).
    review = result["review"]
    assert review["branch"].startswith("audit-fix/")
    assert not Path(result["worktree_path"]).exists()
    # The file snapshots of a finalized execution go with it: nothing can roll it back any more (ADR 0015 §3).
    assert not (tmp_path / "checkpoints" / result["exec_id"]).exists()
    # Verify secrets and node_modules were NOT copied into the isolated worktree, so the branch cannot carry them
    tracked = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "--name-only", review["branch"]],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    assert not {".env", "private.pem", "local.db"} & set(tracked)
    assert not any(name.startswith("node_modules/") for name in tracked)

    # Verify F-CALC-1's verified change IS on the branch, while F-FMT-2 was rolled back to its checkpoint!
    assert "divisor cannot be zero" in _branch_file(repo_dir, review["branch"], "calculator.py")
    assert "print(" not in _branch_file(repo_dir, review["branch"], "formatter.py")

    # Verify the original repository was NOT modified: the user's working tree and branch are untouched.
    assert "divisor cannot be zero" not in (repo_dir / "calculator.py").read_text(encoding="utf-8")
    assert subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip() == head_commit

    with connect(db_path) as conn:
        f1_exec = conn.execute(
            "SELECT status, repair_attempts FROM finding_executions WHERE finding_id='F-CALC-1'"
        ).fetchone()
        f2_exec = conn.execute(
            "SELECT status, repair_attempts, error FROM finding_executions WHERE finding_id='F-FMT-2'"
        ).fetchone()
        f1_lc = conn.execute("SELECT lifecycle FROM findings WHERE finding_id='F-CALC-1'").fetchone()
        f2_lc = conn.execute("SELECT lifecycle FROM findings WHERE finding_id='F-FMT-2'").fetchone()

    assert f1_exec["status"] == "VERIFIED"
    assert int(f1_exec["repair_attempts"]) == 1
    assert f1_lc["lifecycle"] == "RESOLVED"

    assert f2_exec["status"] == "ROLLED_BACK"
    assert int(f2_exec["repair_attempts"]) == 2
    assert "raw print()" in str(f2_exec["error"])
    assert f2_lc["lifecycle"] == "OPEN"


def test_uncommitted_changes_pause_finding_for_reconciliation(tmp_path: Path) -> None:
    repo_dir = tmp_path / "dirty_repo"
    head_commit = _create_isolated_git_repo(repo_dir)

    findings = [
        {
            "finding_id": "F-DIRTY-1",
            "fingerprint": "fp-dirty-calc",
            "title": "Check calc guard",
            "category": "V3",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "file_path": "calculator.py",
            "symbol": "divide",
            "line_start": 4,
            "line_end": 5,
            "evidence": "return a / b",
            "impact": "Division error",
            "recommendation": "Guard zero",
        },
        {
            "finding_id": "F-DIRTY-2",
            "fingerprint": "fp-dirty-fmt",
            "title": "Check dirty working tree pause",
            "category": "V7",
            "severity": "MEDIUM",
            "confidence": "CONFIRMED",
            "file_path": "formatter.py",
            "symbol": "greet",
            "line_start": 1,
            "line_end": 2,
            "evidence": "def greet(name: str) -> str:",
            "impact": "Formatting",
            "recommendation": "Strip name",
        },
    ]
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)

    def remediate_and_dirty_next_file(wt_path: Path, finding: dict[str, Any], attempt: int) -> None:
        if finding["finding_id"] == "F-DIRTY-1":
            (wt_path / "calculator.py").write_text(
                "import logging\nlogger = logging.getLogger(__name__)\n\n"
                "def divide(a: float, b: float) -> float:\n"
                "    if b == 0:\n        raise ValueError('zero')\n    return a / b\n",
                encoding="utf-8",
            )
            # Introduce uncommitted modification to formatter.py in main repo mid-execution
            (repo_dir / "formatter.py").write_text("# uncommitted work in progress\n", encoding="utf-8")

    result = execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=remediate_and_dirty_next_file,
        happy_test_fn=lambda wt, f, a: (True, "ok"),
        adversarial_test_fn=lambda wt, f, a: (True, "ok"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        min_free_mb=1,
    )
    assert result["verified_finding_ids"] == ["F-DIRTY-1"]
    assert result["skipped_reconciliation_ids"] == ["F-DIRTY-2"]


def test_failed_integration_test_quarantines_worktree(tmp_path: Path) -> None:
    repo_dir = tmp_path / "quarantine_repo"
    head_commit = _create_isolated_git_repo(repo_dir)

    findings = [
        {
            "finding_id": "F-Q-1",
            "fingerprint": "fp-q-1",
            "title": "Fix greet",
            "category": "V7",
            "severity": "MEDIUM",
            "confidence": "CONFIRMED",
            "file_path": "formatter.py",
            "symbol": "greet",
            "line_start": 1,
            "line_end": 2,
            "evidence": "def greet(name: str) -> str:",
            "impact": "minor",
            "recommendation": "strip",
        }
    ]
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)

    def fix_greet(wt_path: Path, finding: dict[str, Any], attempt: int) -> None:
        (wt_path / "formatter.py").write_text(
            "def greet(name: str) -> str:\n    return f'Hello, {name.strip()}'\n",
            encoding="utf-8",
        )

    result = execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=fix_greet,
        happy_test_fn=lambda wt, f, a: (True, "ok"),
        adversarial_test_fn=lambda wt, f, a: (True, "ok"),
        integration_test_fn=lambda wt: (False, "End-to-end contract regression detected"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )
    assert result["status"] == "QUARANTINED"
    assert "quarantine" in result
    assert Path(result["quarantine"]["preserved_diff_path"]).is_file()
    # A quarantined execution keeps its snapshots: they are what the owner looks at, and retention sweeps them.
    assert (tmp_path / "checkpoints" / result["exec_id"]).is_dir()

    with connect(db_path) as conn:
        f_row = conn.execute("SELECT lifecycle FROM findings WHERE finding_id='F-Q-1'").fetchone()
        assert f_row["lifecycle"] == "OPEN"
        q_row = conn.execute("SELECT * FROM quarantined_worktrees").fetchone()
        assert q_row is not None
        assert q_row["status"] == "QUARANTINED"


def test_moved_repo_detection_project_discovery_and_disk_guard(tmp_path: Path) -> None:
    repo_dir = tmp_path / "movable_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path = tmp_path / "database" / "auditor.db"
    findings: list[dict[str, Any]] = [
        {
            "finding_id": "F-M-1",
            "fingerprint": "fp-m-1",
            "title": "Sample",
            "category": "V1",
            "severity": "LOW",
            "confidence": "LIKELY",
            "file_path": "calculator.py",
            "symbol": "divide",
            "line_start": 4,
            "line_end": 5,
            "evidence": "return a / b",
            "impact": "i",
            "recommendation": "r",
        }
    ]
    db_path, _ = _setup_project_with_findings(tmp_path, repo_dir, head_commit, findings)

    # Create mock ~/.gemini/config/projects/*.json
    projects_cfg = tmp_path / "projects_config"
    projects_cfg.mkdir()
    relocated_dir = tmp_path / "relocated_repo"
    repo_dir.rename(relocated_dir)

    (projects_cfg / "proj-calc-1.json").write_text(
        json.dumps({
            "id": "proj-calc-1",
            "name": "Calculator Relocated",
            "projectResources": {
                "resources": [
                    {"folderUri": relocated_dir.as_uri()}
                ]
            },
        }),
        encoding="utf-8",
    )

    assert detect_project_id_for_path(relocated_dir, config_root=projects_cfg) == "proj-calc-1"

    moved = detect_moved_repositories(db_path, project_key="calc", config_root=projects_cfg)
    assert len(moved) == 1
    assert moved[0]["health_status"] == "MOVED_OR_MISSING"
    assert str(relocated_dir.resolve()) in moved[0]["relocated_candidates"]

    with pytest.raises(RuntimeError, match="Disk space guard triggered"):
        check_disk_space(tmp_path, min_free_mb=999_999_999)


# --- the sanitizer never delivers the deletion of a file the repository tracks (ADR 0012 §5) --------------------------

def _tracked_repo(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose own committed files look like the fixtures the sanitizer removes on purpose.

    ``tests/fixtures/test_cert.pem``, a fixture database and a ``.env.test`` are tracked, and ``app.py`` is the file a
    fix touches: the scenario the sanitizer used to break, because it deleted the three fixtures in the worktree and
    the delivery commit then committed their deletion.
    """
    repo = tmp_path / "fixture_repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Auditor Test"], check=True, capture_output=True)
    (repo / "app.py").write_text("def answer() -> int:\n    return 41\n", encoding="utf-8")
    fixtures = repo / "tests" / "fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "test_cert.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n", encoding="utf-8"
    )
    (fixtures / "sample.sqlite").write_bytes(b"SQLite format 3\x00fixture")
    (repo / ".env.test").write_text("API_KEY=fixture\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "fixtures"], check=True, capture_output=True)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True, encoding="utf-8"
    ).stdout.strip()
    return repo, head


def _porcelain(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], check=True, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    ).stdout.strip()


def _show_names(repo: Path, rev: str) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(repo), "show", "--name-only", "--format=", rev], check=True, capture_output=True,
        text=True, encoding="utf-8", errors="replace",
    ).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def test_the_sanitizer_hides_a_tracked_fixture_and_the_restore_puts_it_back(tmp_path: Path) -> None:
    repo, _head = _tracked_repo(tmp_path)

    isolation = executor.sanitize_and_verify_worktree_isolation(repo)

    # The agent must still not read them: a tracked secret, a tracked database and a tracked .env.test are gone.
    assert not (repo / "tests" / "fixtures" / "test_cert.pem").exists()
    assert not (repo / "tests" / "fixtures" / "sample.sqlite").exists()
    assert not (repo / ".env.test").exists()
    # ... and they are reported as tracked, so the caller knows they are the repository's own files.
    assert set(isolation["removed_tracked_paths"]) == {
        ".env.test", "tests/fixtures/sample.sqlite", "tests/fixtures/test_cert.pem",
    }

    restored = executor.restore_sanitized_tracked_paths(repo)

    assert set(restored) == set(isolation["removed_tracked_paths"])
    assert (repo / "tests" / "fixtures" / "test_cert.pem").read_text(encoding="utf-8").startswith("-----BEGIN")
    assert (repo / "tests" / "fixtures" / "sample.sqlite").read_bytes() == b"SQLite format 3\x00fixture"
    # The worktree is exactly what the repository tracks again: no deletion is staged or pending.
    assert _porcelain(repo) == ""


def test_hiding_the_tracked_secrets_again_leaves_everything_else_alone(tmp_path: Path) -> None:
    repo, _head = _tracked_repo(tmp_path)
    (repo / "notes.db").write_text("the fix's own new file", encoding="utf-8")

    hidden = executor.hide_tracked_secrets(repo)

    assert set(hidden) == {".env.test", "tests/fixtures/sample.sqlite", "tests/fixtures/test_cert.pem"}
    assert not (repo / ".env.test").exists() and (repo / "app.py").is_file()
    assert (repo / "notes.db").is_file()  # untracked: the sanitizer judges it after the writer, not this step
    assert executor.hide_tracked_secrets(repo) == []
    assert set(executor.restore_sanitized_tracked_paths(repo)) == set(hidden)


def test_hiding_never_deletes_through_a_link_that_leads_outside(tmp_path: Path) -> None:
    import shutil

    repo, _head = _tracked_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "test_cert.pem").write_text("somebody else's file", encoding="utf-8")
    shutil.rmtree(repo / "tests" / "fixtures")
    try:
        (repo / "tests" / "fixtures").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this machine cannot create a symlink")

    assert executor.hide_tracked_secrets(repo) == [".env.test"]
    assert (outside / "test_cert.pem").is_file()


def test_the_verified_fix_commit_never_deletes_a_tracked_fixture(tmp_path: Path) -> None:
    repo, _head = _tracked_repo(tmp_path)
    executor.sanitize_and_verify_worktree_isolation(repo)  # what start_isolated_execution does, first
    (repo / "app.py").write_text("def answer() -> int:\n    return 42\n", encoding="utf-8")  # the fix

    sha = executor._commit_finding(
        repo, repo,
        {"finding_id": "F-1", "title": "Answer the question", "severity": "LOW", "category": "V1",
         "file_path": "app.py"},
    )

    # Only the fix is committed: the tracked fixtures are still in the commit's tree.
    assert _show_names(repo, sha) == ["app.py"]
    for rel in ("tests/fixtures/test_cert.pem", "tests/fixtures/sample.sqlite", ".env.test"):
        assert subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{sha}:{rel}"],
                              capture_output=True).returncode == 0, rel
    # ... and the next writer still cannot read them.
    assert not (repo / "tests" / "fixtures" / "test_cert.pem").exists()


def test_a_tracked_link_inside_the_repository_is_kept_and_one_outside_it_is_restored(tmp_path: Path) -> None:
    repo, _head = _tracked_repo(tmp_path)
    (repo / "v1").mkdir()
    (repo / "v1" / "notes.md").write_text("v1\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (repo / "docs").mkdir()
        (repo / "docs" / "latest").symlink_to("../v1")
        (repo / "escape").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("this machine cannot create a symlink, so the tracked-link case cannot be built")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "links"], check=True, capture_output=True)

    isolation = executor.sanitize_and_verify_worktree_isolation(repo)

    # The link the repository ships and that stays inside it survives; the one that leaves it is hidden.
    assert (repo / "docs" / "latest").is_symlink()
    assert "docs/latest" not in isolation["removed_tracked_paths"]
    assert not (repo / "escape").exists()
    assert "escape" in isolation["removed_tracked_paths"]

    assert "escape" in executor.restore_sanitized_tracked_paths(repo)
    assert (repo / "escape").is_symlink()
    assert _porcelain(repo) == ""
# --- git output is UTF-8, whatever the host's legacy code page says (Windows) -----------------------------------------

def _recording_run(calls: list[tuple[list[str], dict[str, Any]]], stdout_for: Any = None) -> Any:
    """A ``subprocess.run`` stand-in that records its keywords and answers with plain text."""

    def fake_run(args: Any, **kwargs: Any) -> Any:
        argv = [str(a) for a in args]
        calls.append((argv, dict(kwargs)))
        out = stdout_for(argv) if stdout_for is not None else ""
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    return fake_run


def test_every_executor_git_call_decodes_utf8_with_replacement(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """A git call that decoded with the host code page raised UnicodeDecodeError on a UTF-8 repository."""

    def stdout_for(argv: list[str]) -> str:
        if argv[-1] == "--porcelain":
            return " M app.py\n"
        if "rev-parse" in argv:
            return "a" * 40
        return ""

    calls: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setattr(executor.subprocess, "run", _recording_run(calls, stdout_for))
    finding = {"finding_id": "F-1", "title": "t", "severity": "LOW", "category": "V1", "file_path": "app.py"}

    executor._git(tmp_path, "status", "--porcelain")
    executor._run_shell_test(tmp_path, ["python", "-c", "print(1)"])
    executor._commit_finding(tmp_path, tmp_path, finding)
    check = executor.verify_red_team_diff(
        tmp_path, before_snapshot={"app.py": b"a\n"}, after_snapshot={"app.py": b"b\n"}, finding=finding,
    )

    assert check["changed_files"] == ["app.py"]
    assert calls, "no git call was recorded"
    missing = [argv for argv, kwargs in calls
               if kwargs.get("encoding") != "utf-8" or kwargs.get("errors") != "replace"]
    assert missing == []


def test_recovery_git_output_decodes_utf8_with_replacement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setattr(recovery.subprocess, "run", _recording_run(calls, lambda argv: "abc\n"))

    assert recovery.git_output(tmp_path, "rev-parse", "HEAD") == "abc"
    assert [(kwargs.get("encoding"), kwargs.get("errors")) for _argv, kwargs in calls] == [("utf-8", "replace")]


def test_a_git_diff_of_non_utf8_content_is_read_instead_of_lost(tmp_path: Path) -> None:
    """A latin-1 source file used to break the read of ``git diff``: its output was lost to a decode error."""
    repo = tmp_path / "latin1_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    (repo / "note.py").write_bytes(b"x = 'caf\xe9'\n")  # 0xE9: latin-1, not a valid UTF-8 byte sequence
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "latin1"], check=True, capture_output=True)
    before = executor._list_worktree_files(repo)
    (repo / "note.py").write_bytes(b"x = 'caf\xe9'\ny = 'th\xe9'\n")
    after = executor._list_worktree_files(repo)

    diff = executor._git(repo, "diff", "HEAD")
    # The bytes are not UTF-8: they are read with a replacement character, never dropped by a failed decode.
    assert diff.returncode == 0
    assert "caf" in diff.stdout and "th\ufffd" in diff.stdout
    check = executor.verify_red_team_diff(
        repo, before_snapshot=before, after_snapshot=after, finding={"finding_id": "F-1", "file_path": "note.py"},
    )

    assert check["changed_files"] == ["note.py"] and check["passed"] is True


def test_discard_execution_checkpoints_never_leaves_its_folder(tmp_path: Path) -> None:
    """The snapshots of one execution are removed, and a path that leaves the folder is refused, not followed.

    ``exec_id`` is a stored value, so the removal resolves the directory and proves it is inside ``checkpoints/``
    first: a damaged row must never turn into a delete outside the folder the pass owns (ADR 0015 §3).
    """
    from agi_maestro.executor import discard_execution_checkpoints

    root = tmp_path / "checkpoints"
    inside = root / "EXEC-1"
    (inside / "CHK-F-1-abcd1234" / "files").mkdir(parents=True)
    (inside / "CHK-F-1-abcd1234" / "files" / "app.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep me", encoding="utf-8")

    assert discard_execution_checkpoints(root, "EXEC-1") is True
    assert not inside.exists()

    # A stored id that would climb out of the folder is refused, and its target survives.
    assert discard_execution_checkpoints(root, "../outside") is False
    assert (outside / "keep.txt").is_file()

    # Nothing to remove is not a failure either: the execution may never have checkpointed anything.
    assert discard_execution_checkpoints(root, "EXEC-MISSING") is False


# --- the delivered patch file is the patch itself (ADR 0012 §5) -------------------------------------------------------

def _repo_with_a_fix_in_a_worktree(tmp_path: Path) -> tuple[Path, Path, str]:
    """A repository and a detached worktree holding one uncommitted fix on top of its base commit."""
    repo = tmp_path / "patch_repo"
    repo.mkdir()

    def git(*args: str, cwd: Path | None = None) -> str:
        return subprocess.run(
            ["git", "-C", str(cwd or repo), *args], check=True, capture_output=True, text=True, encoding="utf-8",
            errors="replace",
        ).stdout

    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Auditor Test")
    (repo / "mod.py").write_text("def val():\n    return 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "init")
    base = git("rev-parse", "HEAD").strip()
    worktree = tmp_path / "patch_worktree"
    git("worktree", "add", "-q", "--detach", str(worktree), base)
    (worktree / "mod.py").write_text("def val() -> int:\n    return 1\n", encoding="utf-8")
    return repo, worktree, base


def test_the_delivered_patch_is_the_patch_and_never_reaches_our_stdout(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """``format-patch`` ran without ``capture_output``: the file was always empty and the patch went to our stdout.

    Our stdout is the CLI's ``--json`` document and the MCP server's stdio: a raw patch there is a corrupt answer.
    The delivered file is what a reviewer applies, so it must be the patch and the repository must accept it.
    """
    from agi_maestro.executor import deliver_review_branch

    repo, worktree, base = _repo_with_a_fix_in_a_worktree(tmp_path)

    review = deliver_review_branch(
        repo_path=repo, worktree_path=worktree, run_id="RUN-PATCH-1", exec_id="EXEC-PATCH-1-abcdef01",
        base_commit=base, finding_ids=["F-1"], reports_root=tmp_path / "reports",
    )

    patch_path = Path(review["patch_path"])
    assert patch_path.is_file()
    patch = patch_path.read_bytes()
    assert b"diff --git a/mod.py b/mod.py" in patch and b"def val() -> int:" in patch
    check = subprocess.run(
        ["git", "-C", str(repo), "apply", "--check", str(patch_path)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    assert check.returncode == 0, check.stderr
    assert capfd.readouterr().out == ""  # nothing of the patch reached the caller's stdout


# --- the sanitizer's own removals never make a resume or a delivery refuse (ADR 0015 §3) ------------------------------

def _sanitized_execution_worktree(tmp_path: Path) -> tuple[Path, Path, str, str]:
    """A repository with tracked fixtures, its linked worktree, the base commit and the worktree's commit.

    The worktree holds the committed fix of ``F-VERIFIED`` on top of the base, and the sanitizer has run: ``git
    status`` is dirty with the deletion of the fixtures the repository itself tracks.
    """
    repo, head = _tracked_repo(tmp_path)
    worktree = tmp_path / "execution_worktree"
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", "--detach", str(worktree), head],
                   check=True, capture_output=True)
    (worktree / "app.py").write_text("def answer() -> int:\n    return 42\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(worktree), "commit", "-q", "-m", "audit(F-VERIFIED): Answer the question"],
        check=True, capture_output=True,
    )
    commit = subprocess.run(["git", "-C", str(worktree), "rev-parse", "HEAD"], check=True, capture_output=True,
                            text=True, encoding="utf-8").stdout.strip()
    isolation = executor.sanitize_and_verify_worktree_isolation(worktree)
    assert isolation["removed_tracked_paths"]  # the tracked fixtures are what makes the worktree look dirty
    assert _porcelain(worktree) != ""
    return repo, worktree, head, commit


def _seed_execution_rows(
    db_path: Path, *, repo: Path, worktree: Path, base: str, commit: str, status: str,
    review_branch: str | None = None, resolved: bool = False,
) -> None:
    """The rows a resume and a delivery preflight read: the project, the run, its approval and two findings."""
    from agi_maestro.db import connect, initialize

    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('fix', 'Fixture Repo', ?, 'ag-fix')",
            (str(repo),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('RUN-FIX', 'fix', 'EXECUTING', ?, 'tree-clean')",
            (base,),
        )
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids, base_commit,
                   working_tree_hash, expires_at)
               VALUES('APPR-FIX', 'fix', 'RUN-FIX', 'token-fix', '[]', ?, 'tree-clean', '2030-01-01T00:00:00Z')""",
            (base,),
        )
        for finding_id, title in (("F-VERIFIED", "Answer the question"), ("F-INPROGRESS", "Greet the user")):
            conn.execute(
                """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity,
                       confidence, file_path, evidence, impact, recommendation, lifecycle)
                   VALUES(?, 'fix', 'RUN-FIX', ?, ?, 'V1', 'LOW', 'CONFIRMED', 'app.py', 'e', 'i', 'r', ?)""",
                (finding_id, f"fp-{finding_id}", title,
                 "RESOLVED" if resolved and finding_id == "F-VERIFIED" else "OPEN"),
            )
        conn.execute(
            """INSERT INTO execution_runs(exec_id, project_key, run_id, approval_id, status, worktree_path,
                   branch_name, base_commit, working_tree_hash, review_branch)
               VALUES('EXEC-FIX', 'fix', 'RUN-FIX', 'APPR-FIX', ?, ?, 'execution/fix', ?, 'tree-clean', ?)""",
            (status, str(worktree), base, review_branch),
        )
        conn.execute(
            """INSERT INTO finding_executions(finding_exec_id, exec_id, finding_id, status, commit_sha)
               VALUES('FE-1', 'EXEC-FIX', 'F-VERIFIED', 'VERIFIED', ?)""",
            (commit,),
        )
        conn.execute(
            """INSERT INTO finding_executions(finding_exec_id, exec_id, finding_id, status)
               VALUES('FE-2', 'EXEC-FIX', 'F-INPROGRESS', 'IN_PROGRESS')"""
        )
        if resolved:
            conn.execute(
                """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, reason)
                   VALUES('F-VERIFIED', 'fix', 'RUN-FIX', 'OPEN', 'RESOLVED',
                          'VERIFIED_IN_ISOLATED_WORKTREE (EXEC-FIX)')"""
            )
        conn.commit()


def test_a_resume_puts_the_sanitizers_tracked_fixtures_back_before_judging_the_worktree(
    tmp_path: Path,
) -> None:
    """The fixture deletions are the execution's own doing: refusing the resume for them stuck the job in NEEDS_ATTENTION."""
    repo, worktree, base, commit = _sanitized_execution_worktree(tmp_path)
    db_path = tmp_path / "database" / "auditor.db"
    _seed_execution_rows(db_path, repo=repo, worktree=worktree, base=base, commit=commit, status="RUNNING")

    session = executor._resume_session(db_path, exec_id="EXEC-FIX")

    assert session["already_verified"] == ["F-VERIFIED"]
    assert session["approved_finding_ids"] == ["F-INPROGRESS"]  # the interrupted finding runs again
    assert (worktree / "tests" / "fixtures" / "test_cert.pem").is_file()  # put back before the check
    assert _porcelain(worktree) == ""


def test_the_delivery_preflight_puts_the_sanitizers_tracked_fixtures_back(tmp_path: Path) -> None:
    """``--deliver-exec`` refused a worktree because of the sanitizer's own removals, so a good fix could not be delivered."""
    repo, worktree, base, commit = _sanitized_execution_worktree(tmp_path)
    db_path = tmp_path / "database" / "auditor.db"
    _seed_execution_rows(db_path, repo=repo, worktree=worktree, base=base, commit=commit, status="COMPLETED",
                         resolved=True)

    preflight = executor.delivery_preflight(db_path, project_key="fix", exec_id="EXEC-FIX")

    assert preflight["verified_finding_ids"] == ["F-VERIFIED"]
    assert preflight["commit"] == commit
    assert _porcelain(worktree) == ""


# --- a resumed delivery stage records its own result and ends the checkpoints' life (ADR 0015 §3) ---------------------

def test_resuming_a_finalized_delivery_records_the_failed_run_and_drops_the_checkpoints(tmp_path: Path) -> None:
    """A ``local`` project queues nothing, so only ``tests_json`` ends the stage, and the snapshots have served theirs.

    The worktree was deleted before the resume, so the tests cannot run: that is an ``ERROR`` run, and leaving it in
    memory made every later resume owe the same stage again while the full-repo snapshots stayed on disk.
    """
    from agi_maestro.db import connect

    repo, worktree, base, commit = _sanitized_execution_worktree(tmp_path)
    db_path = tmp_path / "database" / "auditor.db"
    _seed_execution_rows(db_path, repo=repo, worktree=worktree, base=base, commit=commit, status="COMPLETED",
                         review_branch="audit-fix/run-fix-abcdef01", resolved=True)
    checkpoints = tmp_path / "checkpoints"
    snapshot = checkpoints / "EXEC-FIX" / "CHK-F-1-abcd1234" / "files"
    snapshot.mkdir(parents=True)
    (snapshot / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(worktree)],
                   check=True, capture_output=True)

    resumed = executor.resume_isolated_execution(db_path, exec_id="EXEC-FIX", checkpoints_root=checkpoints)

    assert resumed["delivery_resumed"] is True
    assert resumed["review"]["tests"]["status"] == "ERROR"
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT tests_json, delivery_json FROM execution_runs WHERE exec_id='EXEC-FIX'"
        ).fetchone()
    stored = json.loads(str(row["tests_json"]))
    assert stored["status"] == "ERROR" and "worktree is gone" in stored["error"]
    assert row["delivery_json"] is None  # a local delivery queues nothing
    assert not (checkpoints / "EXEC-FIX").exists()

    # The stage is over: no later resume owes it again.
    with pytest.raises(RuntimeError, match="not PREFLIGHT, RUNNING or VERIFYING"):
        executor.resume_isolated_execution(db_path, exec_id="EXEC-FIX", checkpoints_root=checkpoints)
