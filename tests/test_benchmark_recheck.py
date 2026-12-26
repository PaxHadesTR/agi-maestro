"""The benchmark fix acceptance: the scope of a fix and the recheck that measures again (ADR 0017 §3).

Hermetic: ``benchmarks.runner.measure`` is patched with a fake that stores each scripted measurement, so no test starts
a container, takes a real measurement or reaches the network; the repositories are throw-away local ones and the commit
capture is real ``git``. Every model call and test run of the repair loop is faked through ``test_repair_loop``'s own
fixtures, and ``conftest`` sets ``AGI_MAESTRO_SKIP_BACKENDS=1``, so no agent CLI runs.
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import executor, paths, repair  # noqa: E402
from agi_maestro.benchmarks import findings as findings_module  # noqa: E402
from agi_maestro.benchmarks import recheck as recheck_module  # noqa: E402
from agi_maestro.benchmarks import runner as runner_module  # noqa: E402
from agi_maestro.benchmarks import stats, store  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.repair import allowed_files, build_repair_prompt  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402
from test_executor_and_recovery import _setup_project_with_findings  # noqa: E402
from test_repair_loop import (  # noqa: E402
    SNAPSHOT_MODELS,
    FakeTests,
    FakeWriter,
    _finding,
    _fix_calculator,
    _one,
    _passed,
    _run,
)

PROJECT = "calc"
BENCHMARK = "parse-document"
METRIC = "parse"
UNIT = "ms"
BASE_MEASUREMENT_ID = "M-BASE-1"
FINDING_ID = "F-BENCH-1"
SLOW_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    return a / b\n"
)
ORIGINAL_FORMATTER = "def greet(name: str) -> str:\n    return f'Hello, {name}'\n"
OWNER_CONFIG: dict[str, Any] = {
    "benchmarks": [
        {
            "project": PROJECT,
            "name": BENCHMARK,
            "argv": ["python", "bench.py"],
            "parser": "line",
            "metric": METRIC,
            "unit": UNIT,
        }
    ]
}


# --- helpers ---------------------------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _bench_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A throw-away repository with a base commit and a head commit: ``(repo, base, head)``.

    The head changes ``calculator.py`` and adds ``.env`` and ``db.sqlite``, so the base..head diff names all three: the
    scope keeps the code file and drops the secret and database files.
    """
    repo = tmp_path / "bench_repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    (repo / "calculator.py").write_text(SLOW_CALCULATOR, encoding="utf-8")
    (repo / "formatter.py").write_text(ORIGINAL_FORMATTER, encoding="utf-8")
    _git(repo, "add", "-f", ".")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "calculator.py").write_text(SLOW_CALCULATOR + "\n# slower\n", encoding="utf-8")
    (repo / ".env").write_text("API_KEY=not-a-real-secret\n", encoding="utf-8")
    (repo / "db.sqlite").write_text("not really a database\n", encoding="utf-8")
    _git(repo, "add", "-f", ".")
    _git(repo, "commit", "-q", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD")
    _git(repo, "branch", "-M", "main")
    return repo, base, head


def _evidence(*, base: str | None, head: str, budget: dict[str, Any] | None = None) -> dict[str, Any]:
    """The ``benchmark_evidence_json`` of a regression finding, as ``upsert_benchmark_findings`` writes it."""
    return {
        "check_id": "PERF-BENCH",
        "measurement_id": BASE_MEASUREMENT_ID,
        "name": BENCHMARK,
        "metric": METRIC,
        "unit": UNIT,
        "direction": "lower",
        "base_commit": base,
        "head_commit": head,
        "seed": 7,
        "base_median": 10.0,
        "head_median": 12.5,
        "ratio_median": 1.25,
        "ratio_mad": 0.0,
        "budget": budget,
        "status": stats.REGRESSION,
        "reason": "the paired median ratio 1.250 exceeds 1.100",
        "exclusive": True,
        "fingerprint": findings_module.benchmark_fingerprint(PROJECT, BENCHMARK, METRIC),
    }


def _benchmark_finding(
    *, base: str | None, head: str, budget: dict[str, Any] | None = None
) -> dict[str, Any]:
    """A ``PERF-BENCH`` finding as the repair loop reads it: no file, and the measurement's own evidence."""
    return {
        "finding_id": FINDING_ID,
        "project_key": PROJECT,
        "check_id": "PERF-BENCH",
        "category": "performance",
        "evidence_class": "E1",
        "severity": "HIGH",
        "file_path": None,
        "benchmark_evidence_json": json.dumps(
            _evidence(base=base, head=head, budget=budget), sort_keys=True
        ),
    }


def _measurement(
    *, base: str | None, head: str, budget: dict[str, Any] | None = None, **overrides: Any
) -> dict[str, Any]:
    """One stored measurement, shaped as ``runner.measure`` writes it."""
    row: dict[str, Any] = {
        "measurement_id": BASE_MEASUREMENT_ID,
        "run_id": "RUN-EXEC-1",
        "project_key": PROJECT,
        "name": BENCHMARK,
        "metric": METRIC,
        "unit": UNIT,
        "direction": "lower",
        "argv_sha256": "a" * 64,
        "base_commit": base,
        "head_commit": head,
        "seed": 7,
        "base_samples": [10.0] * 7,
        "head_samples": [12.5] * 7,
        "head_raw": [12.5] * 7,
        "base_median": 10.0,
        "head_median": 12.5,
        "ratio_median": 1.25,
        "ratio_mad": 0.0,
        "budget": budget,
        "status": stats.REGRESSION,
        "reason": "the paired median ratio 1.250 exceeds 1.100",
        "exclusive": True,
    }
    row.update(overrides)
    return row


def _after(
    *,
    status: str = stats.OK,
    base_median: float | None = 10.0,
    head_median: float | None = 10.2,
    ratio: float | None = 1.02,
    budget: dict[str, Any] | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """One scripted measurement the fake ``measure`` answers with."""
    return {
        "status": status,
        "reason": reason,
        "base_samples": [base_median] * 7 if base_median is not None else None,
        "head_samples": [head_median] * 7 if head_median is not None else None,
        "head_raw": [head_median] * 7 if head_median is not None else None,
        "base_median": base_median,
        "head_median": head_median,
        "head_stat": head_median,
        "ratio_median": ratio,
        "ratio_mad": 0.0 if ratio is not None else None,
        "budget": budget,
    }


def _patch_measure(
    monkeypatch: pytest.MonkeyPatch, script: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Patch ``benchmarks.runner.measure``: each call stores the next scripted row and is recorded."""
    calls: list[dict[str, Any]] = []

    def fake(db: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append({"db": db, **kwargs})
        if not script:
            raise AssertionError("the fake measure has no scripted measurement left")
        row = dict(script.pop(0))
        benchmark = kwargs.get("benchmark") or {}
        row.setdefault("measurement_id", uuid.uuid4().hex)
        row.setdefault("project_key", kwargs.get("project_key"))
        row.setdefault("name", benchmark.get("name"))
        row.setdefault("metric", benchmark.get("metric"))
        row.setdefault("unit", benchmark.get("unit"))
        row.setdefault("direction", benchmark.get("direction"))
        row.setdefault("base_commit", kwargs.get("base_commit"))
        row.setdefault("head_commit", kwargs.get("head_commit"))
        row.setdefault("run_id", kwargs.get("run_id"))
        with connect(Path(db)) as conn:
            stored = store.save_measurement(conn, row)
            conn.commit()
        return {
            **stored,
            "head_stat": row.get("head_stat"),
            "severity": None,
            "scope_note": None,
        }

    monkeypatch.setattr(runner_module, "measure", fake)
    return calls


def _patch_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: OWNER_CONFIG)


def _context_spec() -> dict[str, Any]:
    """A stored runtime context's specification: an image, an argv and a port."""
    return {
        "mode": "image",
        "image": "python:3.12-slim",
        "argv": ["python", "app.py"],
        "port": 8000,
        "environment": {},
        "readiness": {
            "path": "/",
            "interval_seconds": 2,
            "timeout_seconds": 5,
            "start_timeout_seconds": 120,
        },
        "caps": {"cpus": 4.0, "memory_mb": 4096},
    }


def _bench_db(
    tmp_path: Path,
    repo: Path,
    *,
    base: str,
    head: str,
    budget: dict[str, Any] | None = None,
) -> tuple[Path, str]:
    """An approved execution whose finding is the ``PERF-BENCH`` finding a measurement files.

    The execution, its approval and its ``finding_executions`` rows are the real ones ``_setup_project_with_findings``
    writes; the finding row is then turned into the shape ``upsert_benchmark_findings`` would have stored, and the
    measurement it was filed from is stored too.
    """
    db_path, token = _setup_project_with_findings(
        tmp_path, repo, head, [_finding(FINDING_ID, "calculator.py")]
    )
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    with connect(db_path) as conn:
        conn.execute(
            """UPDATE findings SET check_id='PERF-BENCH', category='performance', evidence_class='E1',
                   file_path=NULL, line_start=NULL, line_end=NULL, symbol=NULL, subcategory=?,
                   benchmark_evidence_json=?, verifier_conversation_id='control-plane:benchmark'
               WHERE finding_id=?""",
            (
                BENCHMARK,
                json.dumps(_evidence(base=base, head=head, budget=budget), sort_keys=True),
                FINDING_ID,
            ),
        )
        store.save_measurement(conn, _measurement(base=base, head=head, budget=budget))
        conn.execute(
            """INSERT INTO runtime_contexts(
                   project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
                   approved_by, approved_at, updated_at
               ) VALUES(?, 'image', ?, NULL, NULL, ?, 'owner', '2026-12-09 12:00:00', '2026-12-09 12:00:00')""",
            (
                PROJECT,
                json.dumps(_context_spec(), sort_keys=True),
                json.dumps({"python:3.12-slim": "sha256:" + "a" * 64}, sort_keys=True),
            ),
        )
        conn.commit()
    return db_path, token


def _finding_row(db_path: Path, finding_id: str = FINDING_ID) -> dict[str, Any]:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    assert row is not None
    return dict(row)


def _attempts(db_path: Path, finding_id: str = FINDING_ID) -> list[dict[str, Any]]:
    row = _one(
        db_path,
        "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?",
        finding_id,
    )
    return json.loads(row[0]) if row is not None else []


def _findings_db(tmp_path: Path) -> Path:
    """A database with one project and one finished run: what ``upsert_benchmark_findings`` reads."""
    db = tmp_path / "findings" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, '', '')",
            (PROJECT, PROJECT.upper()),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES('RUN-1', ?, 'COMPLETED', ?, 'tree-hash')""",
            (PROJECT, "a" * 40),
        )
        conn.commit()
    return db


# --- the scope of a fix ----------------------------------------------------------------------------------------------

def test_allowed_files_lists_the_base_to_head_files_and_drops_secret_and_database_files(
    tmp_path: Path,
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    finding = _benchmark_finding(base=base, head=head)

    files = allowed_files(finding, worktree=repo)

    assert files == ["calculator.py"]
    assert _git(repo, "diff", "--name-only", base, head).splitlines() == [
        ".env",
        "calculator.py",
        "db.sqlite",
    ]


def test_a_benchmark_finding_with_no_base_has_no_file_scope(tmp_path: Path) -> None:
    repo, _base, head = _bench_repo(tmp_path)
    finding = _benchmark_finding(base=None, head=head)

    assert allowed_files(finding, worktree=repo) == []


def test_a_benchmark_finding_is_not_a_tool_finding() -> None:
    finding = _benchmark_finding(base="a" * 40, head="b" * 40)

    assert repair._is_benchmark_finding(finding) is True
    assert repair._is_tool_finding(finding) is False


def test_the_prompt_and_the_diff_policy_use_the_same_list(tmp_path: Path) -> None:
    repo, base, head = _bench_repo(tmp_path)
    finding = _benchmark_finding(base=base, head=head)
    allowed = allowed_files(finding, worktree=repo)

    prompt = build_repair_prompt(
        finding,
        worktree=repo,
        allowed=allowed,
        manifest=["calculator.py", "formatter.py"],
        feedback=None,
        attempt=1,
        max_attempts=2,
    )

    assert "- calculator.py" in prompt
    assert "db.sqlite" not in prompt
    assert ".env" not in prompt
    assert BENCHMARK in prompt and METRIC in prompt and "x1.25" in prompt
    assert "at most 1.05" in prompt

    before = executor._list_worktree_files(repo)
    (repo / "calculator.py").write_text(SLOW_CALCULATOR + "\n# fixed\n", encoding="utf-8")
    accepted = executor.verify_red_team_diff(
        repo,
        before_snapshot=before,
        after_snapshot=executor._list_worktree_files(repo),
        finding=finding,
    )
    assert accepted["passed"] is True

    (repo / "other.py").write_text("VALUE = 1\n", encoding="utf-8")
    refused = executor.verify_red_team_diff(
        repo,
        before_snapshot=before,
        after_snapshot=executor._list_worktree_files(repo),
        finding=finding,
    )
    assert refused["passed"] is False
    assert "outside approved finding target" in refused["notes"]


def test_a_budget_only_finding_is_not_execution_eligible(tmp_path: Path) -> None:
    db = _findings_db(tmp_path)
    budget = {"stat": "median", "value": 2.0, "unit": UNIT}
    with connect(db) as conn:
        store.save_measurement(
            conn,
            _measurement(
                base=None,
                head="b" * 40,
                budget=budget,
                run_id="RUN-1",
                status=stats.BUDGET_VIOLATION,
                ratio_median=None,
                ratio_mad=None,
                head_median=3.0,
            ),
        )
        conn.commit()

    with connect(db) as conn:
        ids = findings_module.upsert_benchmark_findings(
            conn,
            project_key=PROJECT,
            audit_run_id="RUN-1",
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha=None,
        )
        conn.commit()

    with connect(db) as conn:
        row = conn.execute("SELECT * FROM findings").fetchone()
    assert ids == [row["finding_id"]]
    assert row["execution_eligible"] == 0
    assert "owner's by hand" in row["recommendation"]
    assert "next audit's measurement resolves it" in row["recommendation"]


# --- the commit capture ----------------------------------------------------------------------------------------------

def test_the_commit_capture_includes_an_uncommitted_change_and_moves_no_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _base, head = _bench_repo(tmp_path)
    (repo / "calculator.py").write_text(SLOW_CALCULATOR + "\n# fixed\n", encoding="utf-8")
    (repo / "new_module.py").write_text("VALUE = 2\n", encoding="utf-8")
    branch_before = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    head_before = _git(repo, "rev-parse", "HEAD")
    status_before = _git(repo, "status", "--porcelain")
    index_dir = tmp_path / "recheck-index"
    index_dir.mkdir()
    monkeypatch.setattr(recheck_module, "_index_directory", lambda: index_dir)

    commit = recheck_module.capture_worktree_commit(repo)

    assert len(commit) in (40, 64)  # SHA-1, or SHA-256 in a repository configured for it
    assert commit != head_before
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == branch_before
    assert _git(repo, "rev-parse", "HEAD") == head_before
    assert _git(repo, "status", "--porcelain") == status_before
    # Nothing was staged in the worktree's own index, and the temporary one is gone.
    assert _git(repo, "diff", "--cached", "--name-only") == ""
    assert not index_dir.exists()
    assert "# fixed" in _git(repo, "show", f"{commit}:calculator.py")
    assert "VALUE = 2" in _git(repo, "show", f"{commit}:new_module.py")


# --- the recheck -----------------------------------------------------------------------------------------------------

def test_the_recheck_measures_against_the_finding_base_and_accepts_a_fixed_benchmark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    calls = _patch_measure(monkeypatch, [_after()])
    _patch_config(monkeypatch)
    (repo / "calculator.py").write_text(SLOW_CALCULATOR + "\n# fixed\n", encoding="utf-8")

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_PASSED
    assert result["reason"] == ""
    assert result["name"] == BENCHMARK and result["metric"] == METRIC
    assert len(calls) == 1
    assert calls[0]["base_commit"] == base
    assert calls[0]["head_commit"] != head
    assert len(calls[0]["head_commit"]) in (40, 64)
    assert calls[0]["run_id"] is None
    assert calls[0]["exclusive"] is True
    assert calls[0]["benchmark"]["name"] == BENCHMARK
    # The captured commit carries the uncommitted fix, and the measurement reads it from the shared object store.
    assert "# fixed" in _git(repo, "show", f"{calls[0]['head_commit']}:calculator.py")
    with connect(db) as conn:
        row = conn.execute(
            "SELECT finding_id, run_id FROM benchmark_measurements WHERE measurement_id=?",
            (result["measurement_id"],),
        ).fetchone()
    assert row is not None
    assert row["finding_id"] == FINDING_ID
    assert row["run_id"] is None


def test_a_ratio_above_the_fix_ratio_is_still_slow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    _patch_measure(monkeypatch, [_after(ratio=1.08, head_median=10.8)])
    _patch_config(monkeypatch)

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_STILL_SLOW
    assert "x1.08" in result["feedback"]
    assert "above 1.05" in result["feedback"]
    assert "10.8 ms" in result["feedback"] and "10 ms" in result["feedback"]


def test_a_no_op_fix_is_still_slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    _patch_measure(
        monkeypatch,
        [_after(status=stats.REGRESSION, base_median=10.0, head_median=12.5, ratio=1.25)],
    )
    _patch_config(monkeypatch)

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_STILL_SLOW
    assert "still regresses" in result["feedback"]


def test_an_unmeasured_new_measurement_is_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    _patch_measure(
        monkeypatch,
        [
            _after(
                status=stats.UNMEASURED,
                reason="host noisy",
                base_median=None,
                head_median=None,
                ratio=None,
            )
        ],
    )
    _patch_config(monkeypatch)

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_UNVERIFIED
    assert "host noisy" in result["reason"]
    assert "cannot be verified" in result["feedback"]


def test_a_budget_still_violated_is_still_slow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    budget = {"stat": "median", "value": 2.0, "unit": UNIT}
    db, _token = _bench_db(tmp_path, repo, base=base, head=head, budget=budget)
    finding = _finding_row(db)
    _patch_measure(
        monkeypatch,
        [
            _after(
                status=stats.BUDGET_VIOLATION,
                head_median=3.0,
                ratio=1.0,
                budget=budget,
            )
        ],
    )
    _patch_config(monkeypatch)

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_STILL_SLOW
    assert "still violates the budget" in result["feedback"]


def test_a_busy_lock_is_unverified_and_never_measures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    calls = _patch_measure(monkeypatch, [_after()])
    _patch_config(monkeypatch)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, state) VALUES('JOB-OTHER', 'audit', 'RUNNING')"
        )
        conn.execute(
            """INSERT INTO engine_measurement_lock(
                   lock_id, holder_kind, job_id, pid, process_start, acquired_at, lease_expires_at
               ) VALUES(1, 'job', 'JOB-OTHER', NULL, NULL, '2026-12-09 12:00:00', '2999-01-01 00:00:00')"""
        )
        conn.commit()

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home", job_id="JOB-1"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_UNVERIFIED
    assert result["reason"] == recheck_module.LOCK_BUSY_REASON
    assert calls == []


def test_a_foreground_recheck_measures_without_the_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    calls = _patch_measure(monkeypatch, [_after()])
    _patch_config(monkeypatch)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, state) VALUES('JOB-OTHER', 'audit', 'RUNNING')"
        )
        conn.execute(
            """INSERT INTO engine_measurement_lock(
                   lock_id, holder_kind, job_id, pid, process_start, acquired_at, lease_expires_at
               ) VALUES(1, 'job', 'JOB-OTHER', NULL, NULL, '2026-12-09 12:00:00', '2999-01-01 00:00:00')"""
        )
        conn.commit()

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_PASSED
    assert calls[0]["exclusive"] is False


def test_a_missing_declaration_is_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    calls = _patch_measure(monkeypatch, [_after()])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})

    result = recheck_module.benchmark_recheck(
        repo, finding, db_path=db, home=tmp_path / "home"
    )

    assert result["status"] == recheck_module.BENCH_RECHECK_UNVERIFIED
    assert "no longer declares" in result["reason"]
    assert calls == []


# --- the wiring ------------------------------------------------------------------------------------------------------

def test_the_repair_loop_rolls_back_a_failed_recheck_and_verifies_on_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db_path, token = _bench_db(tmp_path, repo, base=base, head=head)
    _patch_config(monkeypatch)
    calls = _patch_measure(
        monkeypatch, [_after(ratio=1.08, head_median=10.8), _after()]
    )
    writer = FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed(), _passed()])  # baseline, attempt 1, attempt 2

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    assert len(writer.calls) == 2
    assert "still not accepted" in writer.calls[1]["prompt"]
    assert len(calls) == 2
    attempts = _attempts(db_path)
    assert [attempt["outcome"] for attempt in attempts] == [
        recheck_module.BENCH_RECHECK_STILL_SLOW,
        "VERIFIED",
    ]
    assert attempts[0]["benchmark_recheck"] == recheck_module.BENCH_RECHECK_STILL_SLOW
    assert attempts[0]["benchmark_recheck_detail"]["name"] == BENCHMARK
    assert attempts[1]["benchmark_recheck"] == recheck_module.BENCH_RECHECK_PASSED


def test_the_executor_acceptance_refuses_a_non_passed_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    monkeypatch.setattr(
        recheck_module,
        "benchmark_recheck",
        lambda *args, **kwargs: {
            "status": recheck_module.BENCH_RECHECK_STILL_SLOW,
            "reason": "the paired median ratio 1.080 is above 1.05",
        },
    )

    message = executor._benchmark_recheck_failure(repo, finding, db)

    assert message is not None
    assert recheck_module.BENCH_RECHECK_STILL_SLOW in message
    assert "the paired median ratio 1.080 is above 1.05" in message

    monkeypatch.setattr(
        recheck_module,
        "benchmark_recheck",
        lambda *args, **kwargs: {"status": recheck_module.BENCH_RECHECK_PASSED, "reason": ""},
    )
    assert executor._benchmark_recheck_failure(repo, finding, db) is None


def test_the_executor_acceptance_ignores_a_finding_no_benchmark_produced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(
        recheck_module, "benchmark_recheck", lambda *args, **kwargs: calls.append(args) or {}
    )

    message = executor._benchmark_recheck_failure(
        tmp_path, {"finding_id": "F-CI-1", "check_id": "TEST-CI"}, tmp_path / "db"
    )

    assert message is None
    assert calls == []


def test_a_budget_that_no_longer_validates_is_unverified_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    _patch_measure(monkeypatch, [_after(ratio=1.0, head_median=10.0)])
    _patch_config(monkeypatch)

    def broken(**_kwargs: Any) -> Any:
        raise ValueError("a budget's unit 'parsecs' is not one this program knows")

    monkeypatch.setattr(recheck_module.stats, "fix_accepted", broken)

    result = recheck_module.benchmark_recheck(repo, finding, db_path=db, home=tmp_path / "home")

    assert result["status"] == recheck_module.BENCH_RECHECK_UNVERIFIED
    assert "cannot be judged" in result["reason"]


def test_invalid_benchmark_settings_are_unverified_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _bench_repo(tmp_path)
    db, _token = _bench_db(tmp_path, repo, base=base, head=head)
    finding = _finding_row(db)
    _patch_measure(monkeypatch, [_after(ratio=1.0, head_median=10.0)])
    _patch_config(monkeypatch)

    def broken(_config: Any) -> int:
        raise ValueError("[benchmark] lock_wait_seconds must be between 30 and 3600")

    monkeypatch.setattr(recheck_module.runner_module, "lock_wait_seconds", broken)

    result = recheck_module.benchmark_recheck(repo, finding, db_path=db, home=tmp_path / "home")

    assert result["status"] == recheck_module.BENCH_RECHECK_UNVERIFIED
    assert "[benchmark] settings" in result["reason"]


def test_the_repair_worker_rechecks_as_its_engine_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Inside an Engine job the measurement takes the lock as that job, so the host is held exclusively."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(execution_runs)").fetchall()}
        assert "engine_job_id" in columns
    seen: dict[str, Any] = {}

    def fake_recheck(worktree: Any, finding: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": recheck_module.BENCH_RECHECK_PASSED}

    monkeypatch.setattr(recheck_module, "benchmark_recheck", fake_recheck)

    class _Worker:
        db_path = db
        worktree = tmp_path
        exec_id = "EXEC-1"
        _engine_job_id = repair.RepairWorker._engine_job_id
        _benchmark_recheck = repair.RepairWorker._benchmark_recheck

    monkeypatch.setattr(_Worker, "_engine_job_id", lambda self: "JOB-42")
    _Worker()._benchmark_recheck({"finding_id": "F-1"})
    assert seen["job_id"] == "JOB-42"

    monkeypatch.setattr(_Worker, "_engine_job_id", lambda self: None)
    _Worker()._benchmark_recheck({"finding_id": "F-1"})
    assert seen["job_id"] is None


def test_the_engine_job_id_is_read_from_the_execution(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)

    class _Worker:
        db_path = db
        exec_id = "EXEC-MISSING"

    # No execution row: a foreground caller.
    assert repair.RepairWorker._engine_job_id(_Worker()) is None
