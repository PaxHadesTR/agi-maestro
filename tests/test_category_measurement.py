"""Per-category model measurement (ADR 0014 step 9): the bench_v2 fixtures, the category scores, the overview and
the soft routing preference.

The fixtures are data: ``bench_v2`` tags every FIND defect and decoy with the catalog category and check it belongs
to, and adds two repositories (``orchard`` for bugs, ``harbor`` for tests, architecture and ui) that are measured
once per model after it passes the gate. Nothing here runs a model or a backend CLI.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import primary_lenses as pl  # noqa: E402
from agi_maestro.audit_catalog import CATEGORIES, check_by_id, load_catalog  # noqa: E402
from agi_maestro.backends.base import Eligibility, ModelInfo  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from agi_maestro.dispatcher import Candidate  # noqa: E402

MODELS = ["gemini-4-hydrogen-high", "gemini-4-neon-high", "gemini-4-neon-medium"]


# --- fixtures -------------------------------------------------------------------------------------------

@pytest.fixture()
def db(tmp_path: Path) -> Path:
    """A database with a catalogue and a PASSED probe for every model, so the plan can consider them."""
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    cat.sync_catalog(path, listing="".join(f"{model}\t{model}\n" for model in MODELS))
    for model in MODELS:
        _probe(path, model)
    return path


def _probe(db_path: Path, slug: str) -> None:
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db_path, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": "agy", "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _store_run(db_path: Path, slug: str, suite: str, *, score: float = 1.0,
               by_category: dict[str, dict[str, int]] | None = None, status: str = "OK",
               backend: str = "agy", finished: str | None = None) -> None:
    """One stored measurement row of the current bench, with the per-category part when it is given."""
    kind, _, repo_name = suite.partition(":")
    bench = mb.load_bench()
    finished = finished or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    mb._store(db_path, {
        "run_id": f"B-{uuid.uuid4().hex}", "backend": backend, "model_slug": slug,
        "bench_version": mb.BENCH_VERSION, "bench_sha256": mb.suite_fingerprint(bench, repo_name, kind),
        "suite": suite, "rep": 1, "status": status, "score": score if status == "OK" else None,
        "metrics_json": json.dumps({"missed_real": 0}),
        "category_json": json.dumps(by_category) if by_category is not None else None,
        "total_tokens": 1000, "latency_seconds": 10.0, "conversation_id": None, "error": None,
        "started_at": finished, "finished_at": finished,
    })


def _gate(db_path: Path, slug: str, *, by_category: dict[str, dict[str, int]] | None = None) -> None:
    """The two gate calls of one model."""
    _store_run(db_path, slug, "find:ledger", by_category=by_category)
    _store_run(db_path, slug, "verify:vault")


def _finding(repo: dict[str, Any], file: str, lo: int, hi: int, symbol: str) -> dict[str, Any]:
    """A schema-valid finding on the first non-blank line of a range, with that line as its excerpt."""
    lines = repo["files"][file]
    line = next(index for index in range(lo, hi + 1) if lines[index - 1].strip())
    return {"file_path": file, "line_start": line, "line_end": line, "symbol": symbol, "title": "t",
            "severity": "CRITICAL", "evidence_excerpt": lines[line - 1].strip()}


def _candidate(ref: str, eligibility: Eligibility = Eligibility.ACTIVE) -> Candidate:
    backend, slug = ref.split(":", 1)
    return Candidate(ref=ref, info=ModelInfo(ref=ref, provider_model_id=slug, family="gemini", line=slug),
                     eligibility=eligibility)


# --- the fixtures ---------------------------------------------------------------------------------------

def test_bench_v2_tags_every_find_defect_and_decoy() -> None:
    bench = mb.load_bench()
    assert bench["version"] == "bench_v2" and mb.BENCH_VERSION == "bench_v2"
    known = {check["id"] for check in load_catalog()["checks"]}
    tagged = 0
    for name, kind in mb.bench_suites(bench):
        if kind != "find":
            continue
        repo = bench["repos"][name]
        for item in [*repo["defects"], *repo["decoys"]]:
            assert item["category"] in CATEGORIES, (name, item["id"])
            assert item["check_id"] in known, (name, item["id"])
            # The category is the check's, never a free label (ADR 0014 §1).
            assert check_by_id(item["check_id"])["category"] == item["category"], (name, item["id"])
            tagged += 1
    # ledger 4+6, bundle 4+6, orchard 4+4, harbor 4+4.
    assert tagged == 36


def test_bench_v2_keeps_bench_v1_for_the_old_rows() -> None:
    old = mb.load_bench("bench_v1")
    assert old["version"] == "bench_v1" and set(old["repos"]) == {"ledger", "bundle", "vault", "relay"}
    assert all("category" not in item for repo in old["repos"].values() for item in repo.get("defects") or [])
    # The gate suite keeps its fingerprint across the two versions, so earlier gate measurements stay valid.
    new = mb.load_bench()
    assert mb.suite_fingerprint(old, "ledger", "find") == mb.suite_fingerprint(new, "ledger", "find")


def test_a_bench_v1_gate_row_still_counts(db: Path) -> None:
    old = mb.load_bench("bench_v1")
    mb._store(db, {
        "run_id": f"B-{uuid.uuid4().hex}", "backend": "agy", "model_slug": "gemini-4-neon-high",
        "bench_version": "bench_v1", "bench_sha256": mb.suite_fingerprint(old, "ledger", "find"),
        "suite": "find:ledger", "rep": 1, "status": "OK", "score": 1.0, "metrics_json": "{}",
        "category_json": None, "total_tokens": 1000, "latency_seconds": 10.0, "conversation_id": None,
        "error": None, "started_at": "t", "finished_at": "t",
    })
    # The gate suite's fingerprint did not change with bench_v2, so a model's earlier gate run still counts.
    assert mb.measurements(db)["gemini-4-neon-high"]["find_accuracy"] == 1.0


def test_orchard_and_harbor_have_four_defects_and_four_decoys() -> None:
    bench = mb.load_bench()
    for name in ("orchard", "harbor"):
        repo = bench["repos"][name]
        assert repo["kinds"] == ["find"], name
        assert len(repo["defects"]) == 4 and len(repo["decoys"]) == 4, name
        assert 3 <= len(repo["files"]) <= 5, name
        assert any(line.strip() for line in repo["readme"]), name
        for item in [*repo["defects"], *repo["decoys"]]:
            locations = item.get("locations") or [{"file": item["file"], "lines": item["lines"]}]
            for location in locations:
                lines = repo["files"][location["file"]]
                lo, hi = location["lines"]
                assert 1 <= lo <= hi <= len(lines), (name, item["id"])
                assert any(line.strip() for line in lines[lo - 1:hi]), (name, item["id"])


def test_the_find_repositories_cover_the_five_categories() -> None:
    bench = mb.load_bench()
    covered = {
        item["category"]
        for name, kind in mb.bench_suites(bench) if kind == "find"
        for item in [*bench["repos"][name]["defects"], *bench["repos"][name]["decoys"]]
    }
    assert {"security", "bugs", "architecture", "tests", "ui"} <= covered


def test_the_category_suites_are_the_two_new_repositories() -> None:
    assert mb.CATEGORY_SUITES == ("find:orchard", "find:harbor")
    assert mb.GATE_SUITES == ("find:ledger", "verify:vault")
    bench = mb.load_bench()
    assert set(mb.CATEGORY_SUITES) <= {f"{kind}:{name}" for name, kind in mb.bench_suites(bench)}


# --- scoring --------------------------------------------------------------------------------------------

def test_score_find_reports_the_category_counts() -> None:
    repo = mb.load_bench()["repos"]["orchard"]
    answer = {"findings": [
        _finding(repo, "worker.py", 12, 15, "import_batch"),        # O1
        _finding(repo, "worker.py", 18, 23, "import_with_retry"),   # O2
        _finding(repo, "state.py", 14, 16, "record"),               # OD1, a decoy
    ]}
    scored = mb.score_find(answer, repo)
    assert scored["matched"] == ["O1", "O2"] and scored["decoy_hits"] == ["OD1"]
    assert scored["by_category"]["bugs"] == {"found": 2, "total": 4, "decoys": 4, "decoys_flagged": 1}
    # The overall score is the bench_v1 formula, unchanged by the per-category part.
    assert scored["score"] == round(0.55 * 0.5 + 0.2 * (1 - 0.25) + 0.1 * (2 / 3) + 0.15, 4)


def test_the_overall_score_keeps_the_bench_v1_formula() -> None:
    repo = mb.load_bench()["repos"]["ledger"]
    perfect = {"findings": [_finding(repo, defect["locations"][0]["file"], *defect["locations"][0]["lines"],
                                     defect["locations"][0]["symbol"]) for defect in repo["defects"]]}
    assert mb.score_find(perfect, repo)["score"] == 1.0
    partial = {"findings": perfect["findings"][:3] + [_finding(repo, "views.py", 16, 18, "import_rules")]}
    scored = mb.score_find(partial, repo)
    assert scored["score"] == round(0.55 * 0.75 + 0.2 * (1 - 1 / 6) + 0.1 * 0.75 + 0.15, 4)
    assert scored["by_category"]["security"] == {"found": 3, "total": 4, "decoys": 6, "decoys_flagged": 1}


def test_an_invalid_answer_still_reports_the_category_totals() -> None:
    repo = mb.load_bench()["repos"]["harbor"]
    scored = mb.score_find(None, repo)
    assert scored["schema_valid"] is False and scored["score"] == 0.0
    assert scored["by_category"]["tests"] == {"found": 0, "total": 2, "decoys": 2, "decoys_flagged": 0}
    assert scored["by_category"]["architecture"] == {"found": 0, "total": 1, "decoys": 1, "decoys_flagged": 0}


# --- measurements ---------------------------------------------------------------------------------------

def test_measurements_aggregate_the_category_recall(db: Path) -> None:
    _gate(db, "gemini-4-neon-high",
          by_category={"security": {"found": 3, "total": 4, "decoys": 6, "decoys_flagged": 0}})
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 2, "total": 4, "decoys": 4, "decoys_flagged": 1}})
    _store_run(db, "gemini-4-neon-high", "find:harbor", by_category={
        "tests": {"found": 1, "total": 2, "decoys": 2, "decoys_flagged": 0},
        "architecture": {"found": 0, "total": 1, "decoys": 1, "decoys_flagged": 0},
        "ui": {"found": 1, "total": 1, "decoys": 1, "decoys_flagged": 0},
    })
    measured = mb.measurements(db)["gemini-4-neon-high"]
    assert measured["complete"] is True
    assert measured["category_recall"] == {"architecture": 0.0, "bugs": 0.5, "security": 0.75, "tests": 0.5,
                                           "ui": 1.0}
    assert measured["category_counts"]["bugs"] == {"found": 2, "total": 4}
    assert measured["category_suites_missing"] == []


def test_the_newest_category_run_replaces_the_older_one(db: Path) -> None:
    _gate(db, "gemini-4-neon-high")
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 0, "total": 4, "decoys": 4, "decoys_flagged": 0}})
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 4, "total": 4, "decoys": 4, "decoys_flagged": 0}})
    assert mb.measurements(db)["gemini-4-neon-high"]["category_recall"]["bugs"] == 1.0


def test_a_model_that_never_ran_the_category_suites_has_no_score_for_them(db: Path) -> None:
    _gate(db, "gemini-4-neon-high",
          by_category={"security": {"found": 4, "total": 4, "decoys": 6, "decoys_flagged": 0}})
    measured = mb.measurements(db)["gemini-4-neon-high"]
    assert measured["complete"] is True
    assert measured["category_recall"] == {"security": 1.0}
    assert measured["category_suites_missing"] == ["find:harbor", "find:orchard"]


def test_a_failed_category_run_is_not_a_score(db: Path) -> None:
    _gate(db, "gemini-4-neon-high")
    _store_run(db, "gemini-4-neon-high", "find:orchard", status="ERROR",
               by_category={"bugs": {"found": 4, "total": 4, "decoys": 4, "decoys_flagged": 0}})
    measured = mb.measurements(db)["gemini-4-neon-high"]
    assert "bugs" not in measured["category_recall"]
    assert measured["category_suites_missing"] == ["find:harbor", "find:orchard"]


# --- the overview ---------------------------------------------------------------------------------------

def test_the_overview_shows_the_category_recall_and_not_measured(db: Path) -> None:
    _gate(db, "gemini-4-neon-high",
          by_category={"security": {"found": 3, "total": 4, "decoys": 6, "decoys_flagged": 0}})
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 2, "total": 4, "decoys": 4, "decoys_flagged": 0}})
    _store_run(db, "gemini-4-neon-high", "find:harbor",
               by_category={"tests": {"found": 1, "total": 2, "decoys": 2, "decoys_flagged": 0}})
    # A gated model whose rows carry no category part at all: every category is "not measured" for it.
    _gate(db, "gemini-4-neon-medium")

    overview = cat.catalog_overview(db)
    assert overview["measurements"]["gemini-4-neon-high"]["category_recall"]["bugs"] == 0.5
    assert overview["measurements"]["gemini-4-neon-medium"]["category_recall"] == {}

    text = cli._format_models_overview(overview)
    assert "MEASUREMENTS" in text
    assert "0.75" in text and "0.50" in text          # security and bugs of the measured model
    assert "not measured" in text                     # the categories it never ran, and the other model
    assert "gemini-4-neon-medium" in text
    # --json carries the same data.
    assert json.loads(json.dumps(overview))["measurements"]["gemini-4-neon-high"]["category_counts"]["bugs"] == {
        "found": 2, "total": 4}


def test_the_overview_says_so_when_nothing_is_measured(db: Path) -> None:
    """ADR 0024: no measurement comes before work, so the line names `models setup`, not `models measure`."""
    text = cli._format_models_overview(cat.catalog_overview(db))
    assert "MEASUREMENTS" in text
    assert "no model measured yet" not in text
    assert "run `agimaestro models measure`" not in text
    assert "`agimaestro models setup`" in text


def test_the_mcp_overview_schema_declares_the_measurements() -> None:
    from agi_maestro.mcp_server import TOOL_DEFINITIONS

    spec = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_models_overview")
    assert "measurements" in spec["outputSchema"]["properties"]
    assert "measurements" in spec["outputSchema"]["required"]


# --- the soft preference --------------------------------------------------------------------------------

def test_category_preference_reorders_only_within_equal_groups() -> None:
    active = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    reserve = [_candidate("agy:gemini-4-neon-medium", Eligibility.RESERVE)]
    scores = {"gemini-4-hydrogen-high": {"category_recall": {"bugs": 0.9}},
              "gemini-4-neon-medium": {"category_recall": {"bugs": 1.0}}}
    out = mb.category_preference([*active, *reserve], "bugs", scores)
    assert [candidate.ref for candidate in out] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high",
                                                    "agy:gemini-4-neon-medium"]


def test_an_unmeasured_candidate_goes_after_a_measured_one() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    scores = {"gemini-4-hydrogen-high": {"category_recall": {"bugs": 0.25}}}
    out = mb.category_preference(candidates, "bugs", scores)
    assert [candidate.ref for candidate in out] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]


def test_a_higher_recall_goes_first() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    scores = {"gemini-4-neon-high": {"category_recall": {"bugs": 0.5}},
              "gemini-4-hydrogen-high": {"category_recall": {"bugs": 0.75}}}
    out = mb.category_preference(candidates, "bugs", scores)
    assert [candidate.ref for candidate in out] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]


def test_a_measured_zero_does_not_move_a_candidate_ahead() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    scores = {"gemini-4-neon-high": {"category_recall": {"bugs": 0.0}}}
    out = mb.category_preference(candidates, "bugs", scores)
    assert [candidate.ref for candidate in out] == [candidate.ref for candidate in candidates]


def test_category_preference_adds_and_drops_nothing() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high"),
                  _candidate("agy:gemini-4-neon-medium", Eligibility.RESERVE)]
    scores = {"gemini-4-hydrogen-high": {"category_recall": {"bugs": 0.9}},
              "gemini-4-neon-medium": {"category_recall": {"bugs": 0.1}}}
    out = mb.category_preference(candidates, "bugs", scores)
    assert len(out) == len(candidates)
    assert sorted(candidate.ref for candidate in out) == sorted(candidate.ref for candidate in candidates)


def test_an_empty_score_map_leaves_the_order_unchanged() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high"),
                  _candidate("agy:gemini-4-neon-medium", Eligibility.RESERVE)]
    out = mb.category_preference(candidates, "bugs", {})
    assert [candidate.ref for candidate in out] == [candidate.ref for candidate in candidates]


def test_no_category_leaves_the_order_unchanged() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    scores = {"gemini-4-hydrogen-high": {"category_recall": {"bugs": 0.9}}}
    out = mb.category_preference(candidates, None, scores)
    assert [candidate.ref for candidate in out] == [candidate.ref for candidate in candidates]


def test_a_plain_score_map_is_accepted() -> None:
    candidates = [_candidate("agy:gemini-4-neon-high"), _candidate("agy:gemini-4-hydrogen-high")]
    out = mb.category_preference(candidates, "bugs", {"gemini-4-hydrogen-high": 0.5})
    assert [candidate.ref for candidate in out] == ["agy:gemini-4-hydrogen-high", "agy:gemini-4-neon-high"]


def test_the_dominant_category_is_the_most_common_one() -> None:
    assert pl.dominant_category([{"category": "security"}, {"category": "bugs"}, {"category": "bugs"}]) == "bugs"
    # A tie takes the first check's category.
    assert pl.dominant_category([{"category": "security"}, {"category": "bugs"}]) == "security"
    assert pl.dominant_category([]) is None
    assert pl.dominant_category([{"category": ""}]) is None


# --- planning -------------------------------------------------------------------------------------------

def test_the_plan_adds_the_category_suites_after_the_gate(db: Path) -> None:
    _gate(db, "gemini-4-neon-high")
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    item = next(entry for entry in plan["todo"] if entry["model"] == "gemini-4-neon-high")
    assert item["reason"] == "CATEGORY_SUITES"
    assert item["suites"] == ["find:harbor", "find:orchard"]


def test_a_model_that_ran_the_category_suites_is_not_planned_again(db: Path) -> None:
    _gate(db, "gemini-4-neon-high")
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 4, "total": 4, "decoys": 4, "decoys_flagged": 0}})
    _store_run(db, "gemini-4-neon-high", "find:harbor",
               by_category={"tests": {"found": 2, "total": 2, "decoys": 2, "decoys_flagged": 0}})
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert "gemini-4-neon-high" not in [entry["model"] for entry in plan["todo"]]


def test_the_gate_comes_before_the_category_suites(db: Path) -> None:
    _gate(db, "gemini-4-neon-high")
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    reasons = {entry["model"]: entry["reason"] for entry in plan["todo"]}
    assert reasons["gemini-4-neon-high"] == "CATEGORY_SUITES"
    assert reasons["gemini-4-neon-medium"] == "NEW_OR_INCOMPLETE"
    assert [entry["model"] for entry in plan["todo"]][0] != "gemini-4-neon-high"


# --- migration 23 ---------------------------------------------------------------------------------------

def test_migration_23_adds_the_category_column(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("ALTER TABLE model_benchmark_runs DROP COLUMN category_json")
        conn.execute("PRAGMA user_version = 22")
        conn.commit()
    assert schema_version(db_path) == 22

    out = initialize(db_path, backup=False)

    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(23, SCHEMA_VERSION + 1))
    with connect(db_path) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(model_benchmark_runs)")}
    assert "category_json" in columns


def test_a_stored_run_keeps_its_category_part(db: Path) -> None:
    _store_run(db, "gemini-4-neon-high", "find:orchard",
               by_category={"bugs": {"found": 3, "total": 4, "decoys": 4, "decoys_flagged": 1}})
    with connect(db) as conn:
        row = conn.execute("SELECT category_json FROM model_benchmark_runs").fetchone()
    assert json.loads(row["category_json"])["bugs"]["found"] == 3


def test_the_gate_suites_keep_their_bench_v1_fingerprints() -> None:
    """Tagging bench_v2 must never discard a model's gate measurement: the gate suites' fingerprints are bench_v1's."""
    from agi_maestro import model_benchmarks as mb

    v1 = mb.load_bench("bench_v1")
    v2 = mb.load_bench("bench_v2")
    for suite in mb.GATE_SUITES:
        kind, repo = suite.split(":", 1)
        assert mb.suite_fingerprint(v2, repo, kind) == mb.suite_fingerprint(v1, repo, kind), suite
