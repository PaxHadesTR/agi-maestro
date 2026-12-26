"""PERF-BENCH inside an audit and its E1 findings (ADR 0017 §3 "Evidence: E1", §4).

Hermetic: ``benchmarks.runner.measure_project`` is patched with a fake that returns documents, so no test starts a
container, takes the measurement lock, sleeps or reaches the network. The findings' tests seed
``benchmark_measurements`` rows directly and call ``upsert_benchmark_findings``, the pattern
``tests/test_tool_runner.py`` uses for the tool findings.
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

from agi_maestro import apply_policy, audit_catalog, cli, paths, review, sarif  # noqa: E402
from agi_maestro.audit_catalog import ChecksSpecError, apply_checks_spec, resolve_profile  # noqa: E402
from agi_maestro.benchmarks import findings as findings_module  # noqa: E402
from agi_maestro.benchmarks import runner as runner_module  # noqa: E402
from agi_maestro.benchmarks import stats, store  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402

PROJECT = "svc"
RUN_ID = "RUN-1"
BASE = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"
HEAD = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c"
METRIC = "tests/test_parser.py::test_parse_document"
BENCHMARK = "parse-document"
OWNER_CONFIG: dict[str, Any] = {
    "benchmarks": [
        {
            "project": PROJECT,
            "name": BENCHMARK,
            "argv": ["python", "bench.py"],
            "parser": "line",
            "metric": "parse",
            "unit": "ms",
        }
    ]
}


@pytest.fixture(autouse=True)
def _fresh_catalog(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The catalog is cached in the module, and the user's ``config.toml`` is never read.

    Every test starts and ends with an empty cache, and ``paths.load_config`` answers an empty document unless the
    test patches it itself, so no test depends on the machine it runs on.
    """
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})
    audit_catalog.clear_cache()
    yield
    audit_catalog.clear_cache()


@pytest.fixture(autouse=True)
def _reset_cli_state() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- helpers ---------------------------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _repo(tmp_path: Path) -> Path:
    """A throw-away local repository with one commit and a default branch."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "branch", "-M", "main")
    return repo


def _db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: Path | None = None) -> Path:
    """A database with one project, and the CLI's own paths pointed at it."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, '')",
            (PROJECT, PROJECT.upper(), str(repo) if repo is not None else ""),
        )
        conn.commit()
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db


def _run(
    db: Path,
    *,
    run_id: str = RUN_ID,
    profile: str = "pre-release",
    scope: str = "full",
    scope_json: str | None = None,
) -> None:
    """One audit run row, with the profile and the scope the findings read.

    ``COMPLETED`` is a finished status that is not one of the active ones, so two runs of one project can be seeded
    side by side (`ux_active_audit_per_project` covers ``READY_FOR_REVIEW``).
    """
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(
                   run_id, project_key, status, base_commit, working_tree_hash, profile, scope, scope_json
               ) VALUES(?, ?, 'COMPLETED', ?, 'tree-hash', ?, ?, ?)""",
            (run_id, PROJECT, BASE, profile, scope, scope_json),
        )
        conn.commit()


def _context(db: Path) -> None:
    """A stored runtime context, so the check has a pinned image to measure in."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO runtime_contexts(
                   project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
                   approved_by, approved_at, updated_at
               ) VALUES(?, 'image', ?, NULL, NULL, ?, 'owner', '2026-12-09 12:00:00', '2026-12-09 12:00:00')""",
            (
                PROJECT,
                json.dumps(
                    {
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
                    },
                    sort_keys=True,
                ),
                json.dumps({"python:3.12-slim": "sha256:" + "a" * 64}, sort_keys=True),
            ),
        )
        conn.commit()


def _measurement(**overrides: Any) -> dict[str, Any]:
    """One stored measurement, shaped as ``runner.measure`` writes it."""
    row: dict[str, Any] = {
        "measurement_id": uuid.uuid4().hex,
        "run_id": RUN_ID,
        "project_key": PROJECT,
        "name": BENCHMARK,
        "metric": METRIC,
        "unit": "ms",
        "direction": "lower",
        "argv_sha256": "a" * 64,
        "base_commit": BASE,
        "head_commit": HEAD,
        "seed": 7,
        "base_samples": [10.0] * 7,
        "head_samples": [12.5] * 7,
        "head_raw": [12.5] * 7,
        "base_median": 10.0,
        "head_median": 12.5,
        "ratio_median": 1.25,
        "ratio_mad": 0.0,
        "budget": None,
        "status": stats.REGRESSION,
        "reason": "the paired median ratio 1.250 exceeds 1.100",
        "exclusive": True,
    }
    row.update(overrides)
    return row


def _store(db: Path, *rows: dict[str, Any]) -> None:
    with connect(db) as conn:
        for row in rows:
            store.save_measurement(conn, row)
        conn.commit()


def _findings(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [
            dict(row)
            for row in conn.execute("SELECT * FROM findings ORDER BY finding_id").fetchall()
        ]


def _upsert(db: Path, *, run_id: str = RUN_ID, profile: Any = None) -> list[str]:
    with connect(db) as conn:
        ids = findings_module.upsert_benchmark_findings(
            conn,
            project_key=PROJECT,
            audit_run_id=run_id,
            verification_run_id=f"VRUN-{run_id}",
            snapshot_id="SNAP-1",
            base_commit_sha=BASE,
            resolved_profile=profile,
        )
        conn.commit()
    return ids


def _document(**overrides: Any) -> dict[str, Any]:
    """The document ``measure_project`` answers with."""
    document: dict[str, Any] = {
        "project": PROJECT,
        "head": HEAD,
        "base": BASE,
        "base_reason": None,
        "exclusive": True,
        "benchmarks": [
            {
                "name": BENCHMARK,
                "status": stats.REGRESSION,
                "reason": "the paired median ratio 1.250 exceeds 1.100",
                "severity": stats.HIGH,
                "base_median": 10.0,
                "head_median": 12.5,
                "ratio_median": 1.25,
                "measurement_id": "M-1",
            }
        ],
    }
    document.update(overrides)
    return document


def _patch_measure(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[dict[str, Any]]:
    """Patch ``benchmarks.runner.measure_project`` and record every call's keyword arguments."""
    calls: list[dict[str, Any]] = []

    def fake(db_path: Any, **kwargs: Any) -> Any:
        calls.append({"db_path": db_path, **kwargs})
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(runner_module, "measure_project", fake)
    return calls


def _patch_config(monkeypatch: pytest.MonkeyPatch, config: dict[str, Any]) -> None:
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)


def _program_check(db: Path, run_id: str = RUN_ID) -> dict[str, Any] | None:
    with connect(db) as conn:
        row = conn.execute(
            "SELECT * FROM program_check_runs WHERE run_id=? AND check_id='PERF-BENCH'", (run_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def _events(db: Path, event_type: str) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [
            json.loads(str(row["details"]))
            for row in conn.execute(
                "SELECT details FROM audit_events WHERE event_type=? ORDER BY rowid", (event_type,)
            ).fetchall()
        ]


# --- the catalog and the profiles ------------------------------------------------------------------------------------

def test_the_catalog_gives_perf_bench_the_e1_evidence_class() -> None:
    check = audit_catalog.check_by_id("PERF-BENCH")
    assert check["evidence"] == ["E1"]
    assert check["sources"] == ["program"]
    assert check["diff_scope"] is False


def test_only_pre_release_lists_the_check_in_its_program_checks() -> None:
    assert "PERF-BENCH" in resolve_profile("pre-release")["program_checks"]
    for name in ("quick-pr", "standard", "security-deep"):
        assert "PERF-BENCH" not in resolve_profile(name)["program_checks"]


def test_a_checks_spec_adds_the_program_check_to_standard() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "+PERF-BENCH")
    assert resolved["program_checks"] == ["TEST-CI", "PERF-BENCH"]
    # The program's own check has no pass to join: a pass is a model's work.
    assert "PERF-BENCH" not in [
        check["id"] for one_pass in resolved["passes"] for check in one_pass["checks"]
    ]
    assert resolved["profile_hash"] != resolve_profile("standard")["profile_hash"]


def test_a_checks_spec_adds_a_check_with_both_sources_to_both() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "+ARCH-STRUCTURE")
    assert "ARCH-STRUCTURE" in resolved["program_checks"]
    assert "ARCH-STRUCTURE" in [
        check["id"] for one_pass in resolved["passes"] for check in one_pass["checks"]
    ]


def test_a_tool_only_check_is_still_refused_by_the_spec() -> None:
    with pytest.raises(ChecksSpecError, match="no agent source"):
        apply_checks_spec(resolve_profile("standard"), "+BUG-STATIC")


def test_an_enrichment_is_still_refused_by_the_spec() -> None:
    with pytest.raises(ChecksSpecError, match="enrichment"):
        apply_checks_spec(resolve_profile("standard"), "+INFRA-RUNTIME")


def test_removing_the_program_check_takes_it_out_of_the_program_checks() -> None:
    resolved = apply_checks_spec(resolve_profile("pre-release"), "-PERF-BENCH")
    assert "PERF-BENCH" not in resolved["program_checks"]


# --- running it in an audit ------------------------------------------------------------------------------------------

def test_pre_release_runs_the_check_and_standard_does_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    calls = _patch_measure(monkeypatch, _document())

    assert cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("standard"), None) is None
    assert calls == []
    assert _program_check(db) is None

    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)
    assert record is not None and record["status"] == "RAN"
    assert len(calls) == 1
    assert calls[0]["project_key"] == PROJECT
    assert calls[0]["run_id"] == RUN_ID
    assert calls[0]["default_branch"] == "main"
    assert calls[0]["job_id"] is None
    # A foreground audit's owner labels are this process's pid and start time.
    assert calls[0]["owner"]["pid"] > 0


def test_a_checks_spec_makes_standard_run_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    calls = _patch_measure(monkeypatch, _document())

    resolved = resolve_profile("standard", checks="+PERF-BENCH")
    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolved, "JOB-1")

    assert record is not None and record["status"] == "RAN"
    assert len(calls) == 1
    # An Engine job's owner label is the job, and it takes the lock as a job.
    assert calls[0]["owner"] == {"job_id": "JOB-1"}
    assert calls[0]["job_id"] == "JOB-1"


def test_no_runtime_context_is_a_skip_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    calls = _patch_measure(monkeypatch, _document())

    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record is not None
    assert record["status"] == "SKIPPED"
    assert record["reason"] == "no runtime context declared"
    assert calls == []
    stored = _program_check(db)
    assert stored is not None and stored["reason"] == "no runtime context declared"
    assert _events(db, "AUDIT_BENCHMARKS_RUN")[0]["reason"] == "no runtime context declared"


def test_no_declared_benchmark_is_a_skip_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, {})
    calls = _patch_measure(monkeypatch, _document())

    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record is not None
    assert record["status"] == "SKIPPED"
    assert record["reason"] == "no benchmark declared"
    assert calls == []
    assert _program_check(db)["reason"] == "no benchmark declared"


def test_a_busy_lock_is_a_skip_and_the_audit_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    _patch_measure(monkeypatch, {"status": "parked", "reason": "waiting for the measurement lock"})

    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), "JOB-1")

    assert record is not None
    assert record["status"] == "SKIPPED"
    assert record["reason"] == "the measurement lock was busy"
    assert _program_check(db)["reason"] == "the measurement lock was busy"


def test_an_error_is_a_skip_with_a_redacted_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    _patch_measure(monkeypatch, RuntimeError("the sandbox could not start"))

    record = cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record is not None
    assert record["status"] == "ERROR"
    assert "RuntimeError" in record["reason"]
    assert "the sandbox could not start" in record["reason"]
    assert _program_check(db)["status"] == "ERROR"


def test_the_run_records_every_benchmark_of_the_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _context(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    _patch_measure(
        monkeypatch,
        _document(
            benchmarks=[
                {
                    "name": BENCHMARK,
                    "status": stats.REGRESSION,
                    "reason": "the paired median ratio 1.250 exceeds 1.100",
                    "severity": stats.HIGH,
                    "base_median": 10.0,
                    "head_median": 12.5,
                    "ratio_median": 1.25,
                    "measurement_id": "M-1",
                },
                {
                    "name": "parse-large",
                    "status": stats.UNMEASURED,
                    "reason": "host noisy",
                    "severity": None,
                    "base_median": None,
                    "head_median": None,
                    "ratio_median": None,
                    "measurement_id": "M-2",
                },
            ]
        ),
    )

    cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    stored = _program_check(db)
    details = json.loads(stored["details_json"])
    assert details["base"] == BASE
    assert details["head"] == HEAD
    assert details["exclusive"] is True
    assert [entry["name"] for entry in details["benchmarks"]] == [BENCHMARK, "parse-large"]
    event = _events(db, "AUDIT_BENCHMARKS_RUN")[0]
    assert event["status"] == "RAN"
    assert event["benchmarks"][0]["measurement_id"] == "M-1"
    assert event["benchmarks"][0]["severity"] == "HIGH"
    assert event["benchmarks"][1]["status"] == "unmeasured"
    assert event["benchmarks"][1]["reason"] == "host noisy"


def test_the_audit_completes_when_the_check_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `pre-release` audit with no runtime context records the skip and finishes (ADR 0017 §3)."""
    from test_audit_profiles import _dispatch_case

    row = _dispatch_case(tmp_path, monkeypatch, case="skip", profile="pre-release")

    assert row["profile"] == "pre-release"
    with connect(cli.DB_PATH) as conn:
        record = conn.execute(
            "SELECT status, reason FROM program_check_runs WHERE run_id=? AND check_id='PERF-BENCH'",
            (row["run_id"],),
        ).fetchone()
        events = [
            one[0]
            for one in conn.execute(
                "SELECT event_type FROM audit_events WHERE run_id=?", (row["run_id"],)
            ).fetchall()
        ]
    assert record is not None
    assert record["status"] == "SKIPPED"
    assert record["reason"] == "no runtime context declared"
    assert "AUDIT_BENCHMARKS_RUN" in events


# --- the findings ----------------------------------------------------------------------------------------------------

def test_a_regression_becomes_an_e1_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())

    open_ids = _upsert(db)

    rows = _findings(db)
    assert len(rows) == 1
    finding = rows[0]
    assert open_ids == [finding["finding_id"]]
    assert finding["check_id"] == "PERF-BENCH"
    assert finding["category"] == "performance"
    assert finding["evidence_class"] == "E1"
    assert finding["severity"] == "HIGH"
    assert finding["confidence"] == "CONFIRMED"
    assert finding["lifecycle"] == "OPEN"
    assert finding["execution_eligible"] == 1
    assert finding["file_path"] is None
    assert finding["line_start"] is None
    assert finding["fingerprint"] == findings_module.benchmark_fingerprint(
        PROJECT, BENCHMARK, METRIC
    )
    assert finding["title"] == (
        f"Benchmark {BENCHMARK} regressed: {METRIC} median 12.5 ms vs 10 ms at {BASE[:10]} (x1.25)"
    )
    assert "seed 7" in finding["evidence"]
    assert "held exclusively" in finding["evidence"]
    evidence = json.loads(finding["benchmark_evidence_json"])
    assert evidence["measurement_id"]
    assert evidence["base_commit"] == BASE
    assert evidence["head_commit"] == HEAD
    assert evidence["seed"] == 7
    assert evidence["base_median"] == 10.0
    assert evidence["head_median"] == 12.5
    assert evidence["ratio_median"] == 1.25
    assert evidence["exclusive"] is True


def test_the_measurement_names_its_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())

    open_ids = _upsert(db)

    with connect(db) as conn:
        row = conn.execute("SELECT finding_id FROM benchmark_measurements").fetchone()
    assert row["finding_id"] == open_ids[0]


def test_a_small_regression_is_medium(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement(ratio_median=1.12, head_median=11.2))

    _upsert(db)

    assert _findings(db)[0]["severity"] == "MEDIUM"


def test_a_budget_violation_is_high_and_names_the_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(
        db,
        _measurement(
            status=stats.BUDGET_VIOLATION,
            ratio_median=None,
            ratio_mad=None,
            head_median=3.0,
            budget={"stat": "median", "value": 2.0, "unit": "ms"},
        ),
    )

    _upsert(db)

    finding = _findings(db)[0]
    assert finding["severity"] == "HIGH"
    assert finding["title"] == f"Benchmark {BENCHMARK} exceeds its budget median 2 ms"
    assert "Budget: median 2 ms" in finding["evidence"]


def test_a_regression_and_a_budget_violation_names_both(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(
        db,
        _measurement(
            status=stats.REGRESSION_AND_BUDGET_VIOLATION,
            budget={"stat": "p95", "value": 2.0, "unit": "ms"},
        ),
    )

    _upsert(db)

    title = _findings(db)[0]["title"]
    assert "regressed" in title
    assert "exceeds its budget p95 2 ms" in title


def test_a_second_run_updates_the_same_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    first = _upsert(db)[0]

    _run(db, run_id="RUN-2")
    _store(
        db,
        _measurement(
            run_id="RUN-2",
            head_median=20.0,
            ratio_median=2.0,
            reason="the paired median ratio 2.000 exceeds 1.100",
        ),
    )
    second = _upsert(db, run_id="RUN-2")

    assert second == [first]
    rows = _findings(db)
    assert len(rows) == 1
    assert rows[0]["severity"] == "HIGH"
    assert "median 20 ms" in rows[0]["title"]
    assert rows[0]["last_seen_run_id"] == "RUN-2"
    with connect(db) as conn:
        measurements = conn.execute(
            "SELECT finding_id FROM benchmark_measurements ORDER BY created_at, rowid"
        ).fetchall()
    assert [row["finding_id"] for row in measurements] == [first, first]


def test_an_ok_re_measurement_resolves_the_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    finding_id = _upsert(db)[0]

    _run(db, run_id="RUN-2")
    _store(db, _measurement(run_id="RUN-2", status=stats.OK, head_median=10.0, ratio_median=1.0))
    assert _upsert(db, run_id="RUN-2") == []

    rows = _findings(db)
    assert rows[0]["lifecycle"] == "RESOLVED"
    with connect(db) as conn:
        history = conn.execute(
            "SELECT to_lifecycle, reason FROM finding_history WHERE finding_id=? ORDER BY history_id",
            (finding_id,),
        ).fetchall()
    assert [row["to_lifecycle"] for row in history] == ["OPEN", "RESOLVED"]
    assert history[-1]["reason"] == "BENCHMARK_MEASURED_OK"


def test_an_unmeasured_benchmark_leaves_the_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    _upsert(db)

    _run(db, run_id="RUN-2")
    _store(
        db,
        _measurement(
            run_id="RUN-2",
            status=stats.UNMEASURED,
            reason="host noisy",
            base_median=None,
            head_median=None,
            ratio_median=None,
        ),
    )
    assert _upsert(db, run_id="RUN-2") == []

    assert _findings(db)[0]["lifecycle"] == "OPEN"


def test_a_diff_scope_run_never_resolves_a_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    _upsert(db)

    _run(
        db,
        run_id="RUN-2",
        scope="diff",
        scope_json=json.dumps(
            {"scope": "diff", "base": BASE, "files": {"app.py": [[1, 2]]}, "reason": "diff"}
        ),
    )
    _store(db, _measurement(run_id="RUN-2", status=stats.OK, head_median=10.0, ratio_median=1.0))
    assert _upsert(db, run_id="RUN-2") == []

    assert _findings(db)[0]["lifecycle"] == "OPEN"


def test_an_unmeasured_benchmark_is_never_a_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement(status=stats.UNMEASURED, reason="host noisy"))

    assert _upsert(db) == []
    assert _findings(db) == []


def test_a_dismissed_finding_stays_dismissed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    finding_id = _upsert(db)[0]
    with connect(db) as conn:
        conn.execute("UPDATE findings SET lifecycle='DISMISSED' WHERE finding_id=?", (finding_id,))
        conn.commit()

    _run(db, run_id="RUN-2")
    _store(db, _measurement(run_id="RUN-2", head_median=20.0, ratio_median=2.0))
    assert _upsert(db, run_id="RUN-2") == []

    row = _findings(db)[0]
    assert row["lifecycle"] == "DISMISSED"
    assert row["execution_eligible"] == 0


def test_the_finding_records_the_rubric_source_of_its_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    profile = dict(resolve_profile("pre-release"))
    profile["rubrics"] = {
        "used": [{"source": "user", "id": "perf", "checks": ["PERF-BENCH"]}],
        "repository": {"state": "absent"},
    }

    _upsert(db, profile=profile)

    assert _findings(db)[0]["rubric_source"] == "user"


# --- never auto-approved ----------------------------------------------------------------------------------------------

def _permissive_policy() -> dict[str, Any]:
    """The most permissive policy the schema allows: every severity, every class, no path limit."""
    return apply_policy.validate_policy(
        {
            "enabled": True,
            "max_findings": 1000,
            "severities": list(apply_policy.SEVERITIES),
            "categories_allow": [],
            "categories_deny": [],
            "checks_allow": [],
            "checks_deny": [],
            "evidence_classes": list(apply_policy.ELIGIBLE_EVIDENCE_CLASSES),
            "paths_allow": [],
            "paths_deny": [],
            "max_changed_files": 1000,
            "max_per_day": 1000,
            "expires_at": None,
            "allow_single_model_verification": True,
            "require_family_independence": False,
        }
    )


def test_a_perf_bench_finding_is_never_auto_approved() -> None:
    finding = {
        "finding_id": "F-1",
        "severity": "MEDIUM",
        "category": "performance",
        "check_id": "PERF-BENCH",
        "subcategory": BENCHMARK,
        "evidence_class": "E1",
        "file_path": None,
        "model_independent": 1,
        "model_independence_level": "FAMILY",
    }

    violations = apply_policy.finding_violations(_permissive_policy(), finding)

    assert apply_policy.PERF_BENCH_NEVER_AUTO_APPROVED in violations


def test_a_ui_runtime_finding_without_a_location_is_never_auto_approved() -> None:
    finding = {
        "finding_id": "F-2",
        "severity": "MEDIUM",
        "category": "ui",
        "check_id": "UI-RUNTIME",
        "subcategory": "console",
        "evidence_class": "E1",
        "file_path": None,
        "model_independent": 1,
        "model_independence_level": "FAMILY",
    }

    violations = apply_policy.finding_violations(_permissive_policy(), finding)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED in violations


def test_a_ui_runtime_finding_with_a_location_is_judged_by_the_policy() -> None:
    finding = {
        "finding_id": "F-3",
        "severity": "MEDIUM",
        "category": "ui",
        "check_id": "UI-RUNTIME",
        "subcategory": "console",
        "evidence_class": "E1",
        "file_path": "src/app.py",
        "model_independent": 1,
        "model_independence_level": "FAMILY",
        # The location counts only when the UI check verified it from the application's own log (ADR 0017 §2).
        "ui_evidence_json": json.dumps(
            {"file_path": "src/app.py", "line": 12, "location_source": "sandbox_log_frame"}
        ),
    }

    violations = apply_policy.finding_violations(_permissive_policy(), finding)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED not in violations


def test_a_ui_runtime_file_path_without_a_verified_source_is_never_auto_approved() -> None:
    """A row's file_path alone is not a verified location: the evidence must name the log frame and the line."""
    finding = {
        "finding_id": "F-4",
        "severity": "MEDIUM",
        "category": "ui",
        "check_id": "UI-RUNTIME",
        "subcategory": "http_5xx",
        "evidence_class": "E1",
        "file_path": "src/app.py",
        "model_independent": 1,
        "model_independence_level": "FAMILY",
    }

    violations = apply_policy.finding_violations(_permissive_policy(), finding)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED in violations


# --- the report and SARIF ---------------------------------------------------------------------------------------------

def test_the_report_shows_the_measurement_and_the_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _store(db, _measurement())
    _upsert(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    _patch_measure(
        monkeypatch,
        _document(
            benchmarks=[
                {
                    "name": BENCHMARK,
                    "status": stats.REGRESSION,
                    "reason": "the paired median ratio 1.250 exceeds 1.100",
                    "severity": stats.HIGH,
                    "base_median": 10.0,
                    "head_median": 12.5,
                    "ratio_median": 1.25,
                    "measurement_id": "M-1",
                },
                {
                    "name": "parse-large",
                    "status": stats.UNMEASURED,
                    "reason": "host noisy",
                    "severity": None,
                    "base_median": None,
                    "head_median": None,
                    "ratio_median": None,
                    "measurement_id": "M-2",
                },
            ]
        ),
    )
    _context(db)
    cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    text = review.generate_review_report(db, project_key=PROJECT, run_id=RUN_ID)

    assert "- **Benchmark:**" in text
    assert f"base `{BASE[:10]}` median `10` ms" in text
    assert f"head `{HEAD[:10]}` median `12.5` ms" in text
    assert "ratio `x1.25`" in text
    assert "seed `7`" in text
    assert "host `exclusive`" in text
    assert "- **Benchmarks:** `ran`" in text
    assert "`parse-large`: `unmeasured` — host noisy" in text


def test_the_scope_says_why_the_check_was_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    db = _db(tmp_path, monkeypatch, repo)
    _run(db)
    _patch_config(monkeypatch, OWNER_CONFIG)
    _patch_measure(monkeypatch, _document())
    cli._run_benchmarks(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    text = review.generate_review_report(db, project_key=PROJECT, run_id=RUN_ID)

    assert "- **Benchmarks:** `skipped` — no runtime context declared" in text


def test_sarif_exports_the_finding_with_the_repository_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path, monkeypatch)
    _run(db)
    _store(db, _measurement())
    _upsert(db)

    document = sarif.build_sarif(db, RUN_ID)

    results = document["runs"][0]["results"]
    assert len(results) == 1
    result = results[0]
    assert result["ruleId"] == "PERF-BENCH"
    assert result["properties"]["scope"] == sarif.REPOSITORY_SCOPE
    assert "locations" not in result
    assert result["properties"]["evidence_class"] == "E1"
