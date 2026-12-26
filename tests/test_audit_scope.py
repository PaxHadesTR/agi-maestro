"""The diff scope and the time budget of an audit run (ADR 0014 §5, step 4b).

Every test here builds a real temporary git repository and a throw-away database: the scope is decided by git, so a
fake would prove nothing. No test starts an agent CLI and no test runs a real audit: the pipeline test stops at the
point where a model would be dispatched, because a diff-scope run with an empty diff never gets there.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import audit_scope, cli
from agi_maestro.audit_catalog import canonical_profile_json, resolve_profile
from agi_maestro.audit_scope import (
    budget_seconds_for,
    canonical_scope_json,
    compute_diff_scope,
    discovery_pass_timeout,
    discovery_share_seconds,
    full_scope,
)
from agi_maestro.db import SCHEMA_VERSION, connect, ingest_findings, initialize, schema_version
from agi_maestro.primary_lenses import PRIMARY_LENS_TIMEOUT_SECONDS
from agi_maestro.review import _scope_section
from agi_maestro.verification import submit_verification_results

BASE_SHA = "0123456789abcdef0123456789abcdef01234567"


# --- helpers ----------------------------------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _repo(tmp_path: Path, *, name: str = "repo", branch: str = "main") -> Path:
    """A real repository with one commit on ``main`` (or on ``branch``) and a three-line ``a.py``."""
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "auditor@test.local")
    _git(repo, "config", "user.name", "Auditor Test")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / "a.py").write_text("one\ntwo\nthree\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "branch", "-M", branch)
    return repo


def _commit(repo: Path, path: str, text: str, message: str) -> str:
    (repo / path).write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _db(tmp_path: Path, repo: Path, *, name: str = "db") -> Path:
    """A throw-away database with one project, ``p``, pointing at ``repo``."""
    db = tmp_path / name / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(repo),),
        )
        conn.commit()
    return db


def _run(db: Path, run_id: str, status: str, base_commit: str | None, **extra: Any) -> None:
    """One audit run row; ``extra`` adds columns such as ``profile``, ``scope`` or ``scope_json``."""
    columns = ["run_id", "project_key", "status", "base_commit", *extra]
    values: list[Any] = [run_id, "p", status, base_commit, *extra.values()]
    with connect(db) as conn:
        conn.execute(
            f"INSERT INTO audit_runs({', '.join(columns)}) VALUES({', '.join('?' for _ in columns)})",
            values,
        )
        conn.commit()


def _scope(files: dict[str, list[list[int]]], *, base: str = BASE_SHA) -> dict[str, Any]:
    return {
        "scope": "diff",
        "base": base,
        "files": files,
        "reason": f"diff against {base[:10]} ({len(files)} changed file(s))",
        "file_count": len(files),
        "range_count": sum(len(ranges) for ranges in files.values()),
    }


def _finding(finding_id: str, path: str, start: int, end: int, *, check_id: str = "BUG-LOGIC") -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "fingerprint": f"unchecked-load-return-{finding_id.lower()}",
        "title": f"Unchecked return value in {path}",
        "check_id": check_id,
        "subcategory": "ERROR_HANDLING",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "file_path": path,
        "symbol": "load",
        "line_start": start,
        "line_end": end,
        "evidence": "value = load(path)\nreturn value + 1",
        "impact": "A failed load is used as a number, so the caller crashes instead of reporting the error.",
        "recommendation": "Check the result of load before using it and return an error to the caller.",
    }


def _diff_scope_run(db: Path, run_id: str, status: str, base_commit: str, scope: dict[str, Any]) -> None:
    """A run recorded as a diff-scope run of ``quick-pr``, the way ``dispatch`` records it."""
    _run(
        db,
        run_id,
        status,
        base_commit,
        profile="quick-pr",
        profile_json=canonical_profile_json(resolve_profile("quick-pr")),
        scope="diff",
        scope_base=scope["base"],
        scope_json=canonical_scope_json(scope),
    )


# --- the base ---------------------------------------------------------------------------------------------------


def test_a_feature_branch_diffs_against_the_merge_base_with_main(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "feature")
    _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "feature change")
    db = _db(tmp_path, repo)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "diff"
    assert scope["base"] == _git(repo, "merge-base", "HEAD", "main")
    assert scope["files"] == {"a.py": [[4, 4]]}
    assert scope["file_count"] == 1 and scope["range_count"] == 1


def test_the_default_branch_diffs_against_the_last_verified_audit(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "later")

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "diff"
    assert scope["base"] == base
    assert scope["files"] == {"a.py": [[4, 4]]}


def test_no_earlier_audit_gives_a_full_scope_with_the_reason(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert scope["base"] is None
    assert scope["files"] == {}
    assert scope["file_count"] == 0 and scope["range_count"] == 0
    assert "no earlier audit to diff against" in scope["reason"]


def test_a_repository_without_main_or_master_gives_a_full_scope(tmp_path: Path) -> None:
    repo = _repo(tmp_path, branch="trunk")
    db = _db(tmp_path, repo)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert "no default branch" in scope["reason"]


def test_a_last_audit_whose_commit_is_gone_gives_a_full_scope(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", "f" * 40)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert "is not in the repository" in scope["reason"]


# --- the changed lines ------------------------------------------------------------------------------------------


def test_the_new_side_ranges_of_an_edit_are_the_changed_lines(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    _commit(repo, "a.py", "one\nTWO\nthree\nfour\n", "edit and add")

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["files"] == {"a.py": [[2, 2], [4, 4]]}
    assert scope["range_count"] == 2


def test_a_pure_deletion_keeps_the_line_where_the_code_was_removed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    _commit(repo, "a.py", "one\ntwo\n", "delete the third line")

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    # The hunk is `@@ -3 +2,0 @@`: the new-side line where the removed code sat is 2.
    assert scope["files"] == {"a.py": [[2, 2]]}


def test_a_binary_file_and_a_deleted_file_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "b.bin").write_bytes(b"\x00\x01\x02")
    (repo / "gone.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add files")
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    (repo / "b.bin").write_bytes(b"\x00\x01\x02\x03")
    (repo / "gone.py").unlink()
    _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "change all three")

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["files"] == {"a.py": [[4, 4]]}


def test_an_uncommitted_change_is_included(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    (repo / "a.py").write_text("one\ntwo\nthree\nfour\n", encoding="utf-8")  # never committed

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["files"] == {"a.py": [[4, 4]]}


def test_a_file_the_manifest_excludes_is_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "a secret and a change")

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["files"] == {"a.py": [[4, 4]]}


def test_a_diff_over_the_limit_gives_a_full_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    for index in range(3):
        (repo / f"f{index}.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "three files")
    monkeypatch.setattr(audit_scope, "MAX_DIFF_FILES", 2)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert scope["reason"] == (
        "the diff is too large for a diff-scope audit (3 files): the whole repository is audited"
    )


def test_a_git_error_gives_a_full_scope_and_never_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", _git(repo, "rev-parse", "HEAD"))
    real = audit_scope._git

    def failing(repo_path: Path, *args: str) -> tuple[bool, str, str]:
        if "diff" in args:
            return False, "", "fatal: bad revision"
        return real(repo_path, *args)

    monkeypatch.setattr(audit_scope, "_git", failing)

    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)

    assert scope["scope"] == "full"
    assert "git diff against" in scope["reason"]


# --- no changes -------------------------------------------------------------------------------------------------


def test_a_diff_scope_profile_with_no_changes_gives_the_existing_no_changes_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", _git(repo, "rev-parse", "HEAD"))
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")

    result = cli.dispatch("p", profile="quick-pr")

    assert result["status"] == "NO_CHANGES"
    assert result["reason"] == "NO_CHANGES"
    assert result["run_id"] == "RUN-1"
    assert "--force" in result["hint"] and "whole repository" in result["hint"]
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0] == 1


# --- the prompt -------------------------------------------------------------------------------------------------


def _prompt(repo: Path, scope: dict[str, Any] | None) -> str:
    return cli.build_primary_audit_prompt(
        project={"project_key": "p", "display_name": "P"},
        repo=repo,
        run_id="RUN-1",
        commit="b" * 40,
        tree_hash="hash",
        scope=scope,
    )


def test_a_diff_scope_prompt_has_the_diff_scope_section_before_the_contract(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    scope = _scope({"a.py": [[2, 3], [9, 9]], "src/b.py": [[1, 1]]})

    prompt = _prompt(repo, scope)
    full_prompt = _prompt(repo, None)

    assert "DIFF SCOPE (PROVIDED BY THE CONTROL PLANE)" in prompt
    assert f"- Base commit: {BASE_SHA}" in prompt
    assert "- Changed files: 2" in prompt
    assert "- a.py: lines 2-3, 9-9" in prompt
    assert "- src/b.py: lines 1-1" in prompt
    assert "report only a finding whose evidence cites at least one changed line" in prompt
    # The section comes before the protocol and the submission contract, and the contract stays last.
    assert prompt.index("DIFF SCOPE (PROVIDED BY THE CONTROL PLANE)") < prompt.index("FINDING SUBMISSION CONTRACT:")
    contract = full_prompt[full_prompt.index("FINDING SUBMISSION CONTRACT:"):]
    assert prompt.endswith(contract)
    assert "DIFF SCOPE" not in full_prompt


# --- enforcement ------------------------------------------------------------------------------------------------


def test_ingest_findings_keeps_only_candidates_that_cite_a_changed_line(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    head = _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "grow")
    db = _db(tmp_path, repo)
    _diff_scope_run(db, "RUN-1", "PREFLIGHT", head, _scope({"a.py": [[2, 2]]}))

    stats = ingest_findings(
        db,
        project_key="p",
        run_id="RUN-1",
        findings=[
            _finding("F-IN", "a.py", 2, 2),
            _finding("F-OTHER-FILE", "b.py", 1, 1),
            _finding("F-OUTSIDE", "a.py", 4, 4),
        ],
        report_dir=tmp_path / "reports",
        repo_path=repo,
    )

    assert stats["candidate_count"] == 1
    assert stats["out_of_scope_dropped"] == 2
    with connect(db) as conn:
        kept = [row["candidate_finding_id"] for row in conn.execute("SELECT candidate_finding_id FROM candidate_findings")]
        assert kept == ["F-IN"]
        assert conn.execute("SELECT out_of_scope_count FROM audit_runs WHERE run_id='RUN-1'").fetchone()[0] == 2
        events = conn.execute(
            "SELECT details FROM audit_events WHERE event_type='OUT_OF_SCOPE_FINDINGS_DROPPED'"
        ).fetchall()
        assert len(events) == 1
        assert json.loads(events[0]["details"])["dropped"] == 2


def test_a_full_scope_run_keeps_every_candidate(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    head = _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "grow")
    db = _db(tmp_path, repo)
    _run(
        db,
        "RUN-1",
        "PREFLIGHT",
        head,
        profile="standard",
        profile_json=canonical_profile_json(resolve_profile("standard")),
        scope="full",
        scope_json=canonical_scope_json(full_scope("the profile audits the whole repository")),
    )

    stats = ingest_findings(
        db,
        project_key="p",
        run_id="RUN-1",
        findings=[
            _finding("F-IN", "a.py", 2, 2),
            _finding("F-OTHER-FILE", "b.py", 1, 1),
            _finding("F-OUTSIDE", "a.py", 4, 4),
        ],
        report_dir=tmp_path / "reports",
        repo_path=repo,
    )

    assert stats["candidate_count"] == 3
    assert stats["out_of_scope_dropped"] == 0
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM candidate_findings").fetchone()[0] == 3
        assert conn.execute("SELECT out_of_scope_count FROM audit_runs WHERE run_id='RUN-1'").fetchone()[0] == 0


def test_verifier_discovered_findings_outside_the_changed_lines_are_dropped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    head = _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "grow")
    db = _db(tmp_path, repo)
    _diff_scope_run(db, "RUN-1", "VERIFICATION_PENDING", head, _scope({"a.py": [[2, 2]]}))
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_verification_runs(
                verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status, idempotency_key
            ) VALUES('VRUN-1', 'RUN-1', 'p', 'SNAP-1', ?, 'PENDING', 'IDEMP-1')""",
            (head,),
        )
        conn.commit()

    result = submit_verification_results(
        db,
        audit_run_id="RUN-1",
        verification_run_id="VRUN-1",
        verifier_conversation_id="verifier-conv-1",
        verification_results=[],
        verifier_discovered_findings=[
            _finding("F-IN", "a.py", 2, 2),
            _finding("F-OUT", "a.py", 4, 4),
        ],
    )

    assert result["status"] == "VERIFICATION_RUNNING"
    with connect(db) as conn:
        kept = [row["candidate_finding_id"] for row in conn.execute("SELECT candidate_finding_id FROM candidate_findings")]
        assert kept == ["F-IN"]
        assert conn.execute("SELECT out_of_scope_count FROM audit_runs WHERE run_id='RUN-1'").fetchone()[0] == 1
        events = conn.execute(
            "SELECT details FROM audit_events WHERE event_type='OUT_OF_SCOPE_FINDINGS_DROPPED'"
        ).fetchall()
        assert len(events) == 1
        assert json.loads(events[0]["details"])["source"] == "VERIFIER_DISCOVERED"


# --- the budget -------------------------------------------------------------------------------------------------


def test_quick_pr_passes_get_400_seconds_and_standard_keeps_900() -> None:
    quick = budget_seconds_for(resolve_profile("quick-pr"))
    standard = budget_seconds_for(resolve_profile("standard"))

    assert quick == 600 and standard == 1800
    assert discovery_share_seconds(quick) == 400
    assert discovery_share_seconds(standard) == 1200
    assert discovery_pass_timeout(quick, PRIMARY_LENS_TIMEOUT_SECONDS) == 400
    assert discovery_pass_timeout(standard, PRIMARY_LENS_TIMEOUT_SECONDS) == 900
    # A pass never runs shorter than 120 seconds, whatever the budget says.
    assert discovery_pass_timeout(60, PRIMARY_LENS_TIMEOUT_SECONDS) == 120


# --- migration 17 -----------------------------------------------------------------------------------------------


def test_migration_17_adds_the_scope_and_budget_columns_to_a_version_16_database(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        for column in ("scope", "scope_base", "scope_json", "out_of_scope_count", "budget_seconds"):
            conn.execute(f"ALTER TABLE audit_runs DROP COLUMN {column}")
        conn.execute("PRAGMA user_version = 16")
        conn.commit()
    assert schema_version(db) == 16

    out = initialize(db, backup=False)

    # Every later migration runs on the same upgrade (18 adds the tool runs, 19 makes them applicable, 20 adds the
    # advisory path, 21 the E3 repro, 22 the approved repository rubric file).
    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(17, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_runs)")}
    assert {"scope", "scope_base", "scope_json", "out_of_scope_count", "budget_seconds"} <= columns
    assert schema_version(db) == SCHEMA_VERSION


# --- the Scope section ------------------------------------------------------------------------------------------


def test_the_scope_section_shows_the_diff_base_the_file_count_the_dropped_count_and_the_budget() -> None:
    scope = _scope({"a.py": [[1, 2]], "b.py": [[3, 3]]})
    run = {
        "profile": "quick-pr",
        "profile_hash": "abc",
        "scope": "diff",
        "scope_base": BASE_SHA,
        "scope_json": canonical_scope_json(scope),
        "out_of_scope_count": 3,
        "budget_seconds": 600,
    }

    text = "\n".join(_scope_section(run))

    assert "**Scope:** `diff against 0123456789 (2 files changed)`" in text
    assert "**Out-of-Scope Findings Dropped:** `3`" in text
    assert "**Budget:** `600 s`" in text
    assert "**Discovery Share:** `400 s`" in text


def test_the_scope_section_shows_the_fallback_reason_of_a_full_scope() -> None:
    scope = full_scope("no earlier audit to diff against: the whole repository is audited")
    run = {
        "profile": "quick-pr",
        "profile_hash": "abc",
        "scope": "full",
        "scope_json": canonical_scope_json(scope),
        "budget_seconds": 600,
    }

    text = "\n".join(_scope_section(run))

    assert "**Scope:** `full` — no earlier audit to diff against: the whole repository is audited" in text
    assert "Out-of-Scope Findings Dropped" not in text


def test_the_scope_section_survives_a_broken_scope_json() -> None:
    run = {
        "profile": "quick-pr",
        "profile_hash": "abc",
        "scope": "diff",
        "scope_json": "{not json",
        "out_of_scope_count": 1,
        "budget_seconds": 600,
    }

    text = "\n".join(_scope_section(run))

    assert "the stored scope could not be read" in text
    assert "**Out-of-Scope Findings Dropped:** `1`" in text
    assert "**Budget:** `600 s`" in text


def test_the_scope_section_lists_the_passes_the_time_budget_stopped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", _git(repo, "rev-parse", "HEAD"))
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES('p', 'RUN-1', ?, ?)",
            ("PRIMARY_PASS_TIMEOUT", json.dumps({"passes": ["security-and-bugs"]})),
        )
        conn.commit()
    run = {
        "run_id": "RUN-1",
        "profile": "quick-pr",
        "profile_hash": "abc",
        "scope": "full",
        "budget_seconds": 600,
    }

    text = "\n".join(_scope_section(run, db_path=db))

    assert "**Passes Stopped by the Time Budget:** `security-and-bugs` (stopped at the time budget)" in text


def test_the_scope_section_names_every_pass_that_did_not_finish_with_its_checks_and_reason(tmp_path: Path) -> None:
    """A pass that failed on a broken answer, a backend error or a quota found nothing: the report must say so.

    Without the line, the run reads as a complete, clean audit even though one pass never ran to completion
    (ADR 0015 §3): the coverage is `PARTIAL` and the pass is named with its checks and the reason it stopped.
    """
    repo = _repo(tmp_path)
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", _git(repo, "rev-parse", "HEAD"))
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES('p', 'RUN-1', ?, ?)",
            ("PRIMARY_PASS_FAILED", json.dumps({
                "errors": ["security: the answer was not valid JSON"],
                "completed_passes": ["reliability"],
                "failed_passes": [{"pass": "security", "checks": ["SEC-INJECTION", "SEC-AUTHZ"],
                                   "reason": "the answer was not valid JSON", "quota": False, "timed_out": False}],
                "partial": True,
            })),
        )
        conn.commit()
    run = {
        "run_id": "RUN-1",
        "profile": "standard",
        "profile_hash": "abc",
        "scope": "full",
        "budget_seconds": 1800,
    }

    text = "\n".join(_scope_section(run, db_path=db))

    assert "**Audit Coverage:** `PARTIAL`" in text
    assert "**Passes That Did Not Finish:**" in text
    assert "`security`: the answer was not valid JSON" in text
    assert "checks not covered: `SEC-INJECTION`, `SEC-AUTHZ`" in text
    # A pass that failed on its own is not a time-budget stop: the stopped-passes line stays empty.
    assert "**Passes Stopped by the Time Budget:**" not in text

    # The pass finished in a later attempt of the same run: the audit is complete, and the old failure is history.
    with connect(db) as conn:
        conn.execute("INSERT INTO audit_primary_passes(run_id, pass_name, status) VALUES('RUN-1', 'security', 'FINISHED')")
        conn.commit()
    assert "Did Not Finish" not in "\n".join(_scope_section(run, db_path=db))


# --- review fixes (Gemini, step 4b) -----------------------------------------------------------------------------


def test_a_users_diff_prefix_config_does_not_change_the_paths(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    _git(repo, "config", "diff.mnemonicPrefix", "true")
    _commit(repo, "a.py", "one\ntwo\nthree\nfour\n", "later")
    with connect(db) as conn:
        assert compute_diff_scope(conn, "p", repo)["files"] == {"a.py": [[4, 4]]}
    _git(repo, "config", "diff.noprefix", "true")
    with connect(db) as conn:
        assert compute_diff_scope(conn, "p", repo)["files"] == {"a.py": [[4, 4]]}


def test_a_last_audit_that_is_not_an_ancestor_of_head_gives_a_full_scope(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "feat")
    feature = _commit(repo, "a.py", "one\ntwo\nthree\nfeature\n", "feature work")
    _git(repo, "checkout", "-q", "main")
    db = _db(tmp_path, repo)
    _run(db, "RUN-FEAT", "COMPLETED", feature)
    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)
    assert scope["scope"] == "full"
    assert "not an ancestor" in scope["reason"]


def test_an_untracked_file_is_changed_in_full_and_is_not_no_changes(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    db = _db(tmp_path, repo)
    _run(db, "RUN-1", "COMPLETED", base)
    (repo / "src").mkdir()
    (repo / "src" / "new_endpoint.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    (repo / "blob.bin").write_bytes(b"\x00\x01binary")
    with connect(db) as conn:
        scope = compute_diff_scope(conn, "p", repo)
    assert scope["scope"] == "diff"
    assert scope["files"] == {"src/new_endpoint.py": [[1, 2]]}


def test_an_octal_quoted_utf8_path_is_decoded_as_utf8() -> None:
    from agi_maestro.audit_scope import _unquote_git_path

    assert _unquote_git_path('"caf\\303\\251.py"') == "caf\u00e9.py"


def test_a_form_feed_inside_an_added_line_does_not_break_the_hunk_count() -> None:
    from agi_maestro.audit_scope import _parse_diff

    patch = (
        "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,0 +2,2 @@\n"
        "+x = 'a\fb'\n+y = 2\n"
        "diff --git a/z.py b/z.py\n--- a/z.py\n+++ b/z.py\n@@ -3,0 +4 @@\n+z = 3\n"
    )
    assert _parse_diff(patch) == {"x.py": [[2, 3]], "z.py": [[4, 4]]}


def test_a_malformed_range_list_reads_as_no_scope() -> None:
    from agi_maestro.db import run_scope

    assert run_scope({"scope": "diff", "scope_json": '{"files": {"a.py": [1, 2]}}'}) is None
    assert run_scope({"scope": "diff", "scope_json": '{"files": {"a.py": [[1, 2]]}}'}) is not None
