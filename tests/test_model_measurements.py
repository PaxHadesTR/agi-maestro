"""Tier measurements, the measured routing engine, quota-aware planning and chat notices."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import paths  # noqa: E402
from agi_maestro import discovery  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_lanes as ml  # noqa: E402
from agi_maestro import model_notices as mn  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_routing_proposals as rp  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.model_registry import RoutingTier, current_host_app, get_active_routing_table  # noqa: E402
from test_model_probes import _snapshot  # noqa: E402

MODELS = ["gemini-4-hydrogen-medium", "gemini-4-hydrogen-high", "gemini-4-neon-medium", "gemini-4-neon-high",
          "gemini-4-test-high"]
TABLE = {"ENTRY": "agy:gemini-4-hydrogen-medium", "STANDARD": "agy:gemini-4-hydrogen-high",
         "CRITICAL": "agy:gemini-4-neon-medium", "CATASTROPHIC": "agy:gemini-4-test-high"}


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    cat.sync_catalog(path, listing="".join(f"{m}\t{m}\n" for m in MODELS))
    for m in MODELS:
        _probe(path, m)
    with connect(path) as conn:
        conn.execute("""INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                        decided_at, decided_by) VALUES('RT-cur', ?, 'ACTIVE', ?, 't', 't', 'tester')""",
                     (current_host_app(), json.dumps(TABLE)))
        conn.commit()
    return path


def _probe(db: Path, slug: str) -> None:
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": "agy", "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _probe_ref(db: Path, ref: str) -> None:
    """A PASSED probe of a qualified ref, stored under its own backend."""
    backend, slug = ref.split(":", 1)
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "CLI_STREAM",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _measure(db: Path, slug: str, find: float, verify: float, tokens: int, *, finished: str | None = None,
             skip: tuple[str, ...] = (), backend: str = "agy", latency: float = 100.0) -> None:
    bench = mb.load_bench()
    finished = finished or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    for repo, kind in mb.bench_suites(bench):
        suite = f"{kind}:{repo}"
        if suite in skip:
            continue
        mb._store(db, {"run_id": f"B-{uuid.uuid4().hex}", "backend": backend, "model_slug": slug,
                       "bench_version": mb.BENCH_VERSION, "bench_sha256": mb.suite_fingerprint(bench, repo, kind),
                       "suite": suite, "rep": 1, "status": "OK", "score": find if kind == "find" else verify,
                       "metrics_json": json.dumps({"missed_real": 0 if verify == 1.0 else 1}),
                       "total_tokens": tokens, "latency_seconds": latency, "conversation_id": None,
                       "error": None, "started_at": finished, "finished_at": finished})


def _measure_all(db: Path, standard_high_tokens: int = 22000) -> None:
    _measure(db, "gemini-4-hydrogen-medium", 0.95, 0.90, 18000)
    _measure(db, "gemini-4-hydrogen-high", 0.97, 0.90, standard_high_tokens)
    _measure(db, "gemini-4-neon-medium", 0.97, 0.95, 20000)
    _measure(db, "gemini-4-neon-high", 0.98, 1.00, 28000)
    _measure(db, "gemini-4-test-high", 0.96, 0.958, 31000)


# --- suites and scoring -------------------------------------------------------------------------------

def _perfect_find(repo: dict) -> dict:
    out = []
    for d in repo["defects"]:
        loc = d["locations"][0]
        lo, hi = loc["lines"]
        lines = repo["files"][loc["file"]]
        line = next(i for i in range(lo, hi + 1) if lines[i - 1].strip())
        out.append({"file_path": loc["file"], "line_start": line, "line_end": line, "symbol": loc["symbol"],
                    "title": d["id"], "severity": "CRITICAL", "evidence_excerpt": lines[line - 1].strip()})
    return {"findings": out}


def _perfect_verify(repo: dict) -> dict:
    first = next(iter(repo["files"]))
    return {"results": [{"id": cid, "verdict": c["verdict"], "file": (c.get("evidence") or [[first]])[0][0],
                         "line": (c.get("evidence") or [[None, 1]])[0][1], "reason": "r"}
                        for cid, c in repo["claims"].items()]}


def test_bench_suites_are_consistent() -> None:
    bench = mb.load_bench()
    assert mb.bench_suites(bench) == [("ledger", "find"), ("bundle", "find"), ("orchard", "find"),
                                      ("harbor", "find"), ("vault", "verify"), ("relay", "verify")]
    for name, kind in mb.bench_suites(bench):
        repo = bench["repos"][name]
        if kind == "find":
            assert len(repo["defects"]) == 4 and len(repo["decoys"]) >= 4, name
            for d in repo["defects"]:
                for loc in d["locations"]:
                    assert loc["file"] in repo["files"] and loc["lines"][1] <= len(repo["files"][loc["file"]]), (name, d)
            assert mb.score_find(_perfect_find(repo), repo)["score"] == 1.0
        else:
            claims = repo["claims"]
            real = [c for c in claims.values() if c["verdict"] == "CONFIRMED"]
            assert len(claims) == 12 and 4 <= len(real) <= 8, name
            for c in real:
                for f, lo, hi in c["evidence"]:
                    assert f in repo["files"] and 1 <= lo <= hi <= len(repo["files"][f]), (name, c)
                    assert all(repo["files"][f][i - 1].strip() for i in (lo, hi)), (name, c)  # no blank edges
            assert mb.score_verify(_perfect_verify(repo), repo)["score"] == 1.0
    fps = {mb.suite_fingerprint(bench, r, k) for r, k in mb.bench_suites(bench)}
    assert len(fps) == 6 and len(mb.bench_sha256()) == 64


def test_find_scoring_penalises_decoys_fabrication_and_misses() -> None:
    repo = mb.load_bench()["repos"]["ledger"]
    perfect = _perfect_find(repo)
    decoy_line = repo["files"]["views.py"][17].strip()  # yaml.load(... SafeLoader) on line 18
    with_decoy = {"findings": perfect["findings"] + [{"file_path": "views.py", "line_start": 18, "line_end": 18,
                  "symbol": "import_rules", "title": "yaml", "evidence_excerpt": decoy_line}]}
    s = mb.score_find(with_decoy, repo)
    assert s["decoy_hits"] == ["LD1"] and s["score"] < 1.0
    fabricated = {"findings": perfect["findings"][:3] + [{"file_path": "auth.py", "line_start": 1, "line_end": 1,
                  "symbol": "x", "title": "t", "evidence_excerpt": "this line does not exist"}]}
    s = mb.score_find(fabricated, repo)
    assert s["fabricated"] == 1 and s["missed"] == ["L4"]
    assert mb.score_find(None, repo)["score"] == 0.0


def test_an_answer_with_no_finding_at_all_scores_nothing() -> None:
    """An empty findings list is schema-valid, so the run stays OK; it earns no decoy or integrity credit."""
    repo = mb.load_bench()["repos"]["ledger"]
    s = mb.score_find({"findings": []}, repo)
    assert s["schema_valid"] is True and s["score"] == 0.0
    assert s["findings"] == 0 and s["matched"] == []


def test_verify_scoring_counts_missed_real_and_false_confirms() -> None:
    repo = mb.load_bench()["repos"]["relay"]
    answer = _perfect_verify(repo)
    for r in answer["results"]:
        if r["id"] == "C3":
            r["verdict"] = "REFUTED"   # real defect refuted (eval "sandbox" trusted)
        if r["id"] == "C2":
            r["verdict"] = "CONFIRMED"  # safe code confirmed
    s = mb.score_verify(answer, repo)
    assert s["missed_real"] == 1 and s["false_confirm"] == 1 and s["score"] < 1.0


def test_measure_model_runs_every_suite_and_aggregates(db: Path) -> None:
    backend = FakeBackend(attestation=AttestationLevel.RUNTIME_ATTESTED, observed_family="gemini")
    runs = mb.measure_model(db, "gemini-4-neon-high", reps=2, backend=backend)
    assert len(runs) == 12 and all(r["status"] == "OK" for r in runs)
    m = mb.measurements(db)["gemini-4-neon-high"]
    assert m["complete"] and m["find_accuracy"] == 1.0 and m["verify_accuracy"] == 1.0
    assert m["tokens_per_call"] == 1234.0


def test_gate_is_one_find_and_one_verify_suite(db: Path) -> None:
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 1000, skip=("verify:relay",))
    assert mb.measurements(db)["gemini-4-neon-high"]["complete"] is True  # relay is not a gate suite
    _measure(db, "gemini-4-neon-medium", 1.0, 1.0, 1000, skip=("verify:vault",))
    m = mb.measurements(db)["gemini-4-neon-medium"]
    assert m["complete"] is False and m["missing_suites"] == ["verify:vault"]


def test_a_named_measure_job_records_the_models_it_measured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A named run answers the plan's own ``measured`` block, so the job's document is not an empty list."""
    from agi_maestro.engine import kinds, model_task

    db_path = tmp_path / "home" / "database" / "auditor.db"
    initialize(db_path)
    monkeypatch.setattr(mb, "measure_model", lambda db, model, **kwargs: [
        {"status": "OK", "suite": "find:ledger"}, {"status": "OK", "suite": "verify:vault"},
    ])
    job = {
        "job_id": "JOB-MEASURE",
        "kind": "model_task",
        "wake_count": 0,
        "payload_json": json.dumps({
            "operation": "measure",
            "trigger": "gui",
            "params": {"models": ["agy:gemini-4-neon-high", "agy:gemini-4-neon-medium"]},
        }),
    }
    ctx = kinds.JobContext(job=job, db_path=db_path, app_home=tmp_path / "home", set_step=lambda step: None)

    result = model_task.model_task_handler(ctx)

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result
    assert result.result["measured"] == ["agy:gemini-4-neon-high", "agy:gemini-4-neon-medium"]
    assert result.result["deferred"] == 0


def test_plan_never_remeasures_a_gated_model(db: Path) -> None:
    old = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    for slug in MODELS:
        _measure(db, slug, 1.0, 1.0, 1000, finished=old)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert plan["todo"] == []


# --- planning -----------------------------------------------------------------------------------------

def test_plan_measures_table_models_first_and_respects_quota(db: Path) -> None:
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=3)
    first = [t["model"] for t in plan["todo"]]
    assert set(first) <= {model.split(":")[1] for model in TABLE.values()}  # table models first
    assert len(first) == 3
    low = mb.measurement_plan(db, quota={"Gemini Models": 20.0})
    assert not low["todo"] and all(d["reason"] == "QUOTA_LOW" for d in low["deferred"])
    unknown = mb.measurement_plan(db, quota=None, max_models=10)
    assert len(unknown["todo"]) == 1 and any(d["reason"] == "UNKNOWN_QUOTA" for d in unknown["deferred"])


def test_weekly_runs_measurements() -> None:
    from agi_maestro import weekly_scheduler as ws

    src = Path(ws.__file__).read_text(encoding="utf-8")
    assert '"--measure"' in src and '"--evidence"' in src


def test_repeatedly_failing_model_waits_and_partial_runs_only_missing_suites(db: Path) -> None:
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 1000, skip=("verify:vault",))
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    item = next(t for t in plan["todo"] if t["model"] == "gemini-4-neon-high")
    assert item["suites"] == ["verify:vault"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    for _ in range(mb.MAX_RECENT_FAILURES):
        mb._store(db, {"run_id": f"B-{uuid.uuid4().hex}", "backend": "agy", "model_slug": "gemini-4-neon-high",
                       "bench_version": mb.BENCH_VERSION, "suite": "verify:vault",
                       "bench_sha256": mb.suite_fingerprint(mb.load_bench(), "vault", "verify"),
                       "rep": 1, "status": "ERROR", "score": None, "metrics_json": "{}", "total_tokens": 0,
                       "latency_seconds": 1.0, "conversation_id": None, "error": "x", "started_at": now,
                       "finished_at": now})
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert {"model": "gemini-4-neon-high", "reason": "REPEATED_FAILURES"} in plan["deferred"]


def test_find_credit_needs_the_defect_function() -> None:
    repo = mb.load_bench()["repos"]["ledger"]
    line = repo["files"]["store.py"][19].strip()  # inside decoy fee(), two lines from purge_old
    near = {"findings": [{"file_path": "store.py", "line_start": 20, "line_end": 21, "symbol": "fee", "title": "eval",
                          "severity": "CRITICAL", "evidence_excerpt": line}]}
    s = mb.score_find(near, repo)
    assert s["matched"] == [] and s["decoy_hits"] == ["LD6"]


def test_verify_requires_every_candidate_once_with_real_citations() -> None:
    repo = mb.load_bench()["repos"]["vault"]
    assert mb.score_verify({"results": []}, repo)["schema_valid"] is False
    dup = _perfect_verify(repo)
    dup["results"][1]["id"] = dup["results"][0]["id"]
    assert mb.score_verify(dup, repo)["schema_valid"] is False
    fake = _perfect_verify(repo)
    fake["results"][0]["line"] = 99999  # C1 (real defect) cited at a line that does not exist
    s = mb.score_verify(fake, repo)
    assert s["schema_valid"] and "C1" in s["bad_citation"] and s["missed_real"] == 1
    readme = _perfect_verify(repo)
    readme["results"][1].update(file="README.md", line=1)  # README facts may justify a REFUTED (C2)
    assert mb.score_verify(readme, repo)["score"] == 1.0


def test_unattested_runs_do_not_count(db: Path) -> None:
    bench = mb.load_bench()
    for level in (AttestationLevel.REQUESTED_ONLY, AttestationLevel.CLI_STREAM):
        out = mb.run_suite(db, "gemini-4-neon-high", "ledger", "find",
                           backend=FakeBackend(attestation=level, observed_family="gemini"), bench=bench)
        assert out["status"] == "ATTESTATION_FAILED"
    assert "gemini-4-neon-high" not in mb.measurements(db) or not mb.measurements(db)["gemini-4-neon-high"]["complete"]


def test_latest_runs_replace_older_ones(db: Path) -> None:
    old = (datetime.now(timezone.utc) - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _measure(db, "gemini-4-neon-high", 0.5, 0.5, 1000, finished=old)
    _measure(db, "gemini-4-neon-high", 0.5, 0.5, 1000, finished=old)
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 2000)
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 2000)
    m = mb.measurements(db)["gemini-4-neon-high"]
    assert m["find_accuracy"] == 1.0 and m["tokens_per_call"] == 2000.0 and m["measured_at"] > old


def test_no_model_name_needs_its_own_quota_group(db: Path) -> None:
    # ADR 0011 section 8: scarcity is a property of a quota pool, never of a model name.
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert not [d for d in plan["deferred"] if d["reason"] == "QUOTA_UNKNOWN"], plan["deferred"]


def test_unmeasured_non_table_models_prefer_high_then_defer_the_other_efforts(db: Path) -> None:
    for slug in ("gemini-4-hydrogen-medium", "gemini-4-hydrogen-high", "gemini-4-neon-medium", "gemini-4-test-high"):
        _measure(db, slug, 0.9, 0.9, 1000)
    cat.sync_catalog(db, listing="".join(f"{m}\t{m}\n" for m in MODELS + ["gemini-4-neon-low", "gemini-4-neon-xhigh"]))
    for m in ("gemini-4-neon-low", "gemini-4-neon-xhigh"):
        _probe(db, m)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    # One effort per line per run: high is the line's representative here, its other efforts wait for a later run.
    assert [t["model"] for t in plan["todo"]] == ["gemini-4-neon-high"]
    assert {"model": "gemini-4-neon-xhigh", "reason": "LINE_REPRESENTATIVE_FIRST"} in plan["deferred"]
    assert {"model": "gemini-4-neon-low", "reason": "LINE_REPRESENTATIVE_FIRST"} in plan["deferred"]


def test_cli_setup_and_measure_share_one_lock(tmp_path: Path) -> None:
    import os
    import subprocess

    home = tmp_path / "home"
    (home / "locks").mkdir(parents=True)
    initialize(home / "database" / "auditor.db")
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(home),
           "AGI_MAESTRO_DB": str(home / "database" / "auditor.db")})
    # The lock is an OS file lock on `locks/models-measure.lock`: while another measurement holds it, a foreground
    # `models setup` answers BUSY instead of spending the same quota twice.
    with ml.measure_lock(home) as held:
        assert held is True
        out = subprocess.run([sys.executable, "-m", "agi_maestro", "models", "setup"], capture_output=True, text=True,
                             env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert out.returncode == 0 and '"BUSY"' in out.stdout


def test_changed_suite_only_invalidates_its_own_runs(db: Path, monkeypatch) -> None:
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 1000)
    assert mb.measurements(db)["gemini-4-neon-high"]["complete"]
    real = mb.suite_fingerprint
    monkeypatch.setattr(mb, "suite_fingerprint",
                        lambda bench, r, k: "changed" if (r, k) == ("vault", "verify") else real(bench, r, k))
    m = mb.measurements(db)["gemini-4-neon-high"]
    assert not m["complete"] and m["missing_suites"] == ["verify:vault"] and m["find_accuracy"] == 1.0


def test_run_suite_rejects_a_kind_the_repository_is_not_for(db: Path) -> None:
    with pytest.raises(mb.BenchmarkError):
        mb.run_suite(db, "gemini-4-neon-high", "vault", "find")


def test_agy_model_without_backend_uses_registry(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend = FakeBackend(attestation=AttestationLevel.RUNTIME_ATTESTED, observed_family="gemini")
    seen: list[str] = []

    def fake_by_name(name: str) -> Any:
        seen.append(name)
        return backend if name == "agy" else None

    monkeypatch.setattr(mb.registry, "backend_by_name", fake_by_name)
    out = mb.run_suite(db, "gemini-4-neon-high", "ledger", "find")
    assert seen == ["agy"]
    assert out["status"] == "OK" and out["score"] == 1.0


# --- the two-call gate through any backend (ADR 0011 §1) -----------------------------------------

class FakeBackend:
    """A ``Backend`` that answers each gate suite with a perfect payload and records the requests.

    By default it reports the requested model's own line and a known family, which is what an honest backend does;
    the tests that check the identity gate override ``observed_line``/``observed_family``.
    """

    name = "fake"

    def __init__(self, *, attestation: AttestationLevel = AttestationLevel.CLI_STREAM,
                 status: DispatchStatus = DispatchStatus.OK, observed_line: str | None = None,
                 observed_family: str = "glm") -> None:
        self.attestation, self.status = attestation, status
        self.observed_line, self.observed_family = observed_line, observed_family
        self.requests: list[DispatchRequest] = []

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        bench = mb.load_bench()
        name, kind = next((r, k) for r, k in mb.bench_suites(bench)
                          if mb.build_prompt(bench["repos"][r], k) == request.prompt)
        repo = bench["repos"][name]
        self.requests.append(request)
        answer = _perfect_find(repo) if kind == "find" else _perfect_verify(repo)
        return DispatchResult(status=self.status, requested_model=request.model_ref, structured_output=answer,
                              observed_model=request.model_ref,
                              observed_line=self.observed_line if self.observed_line is not None else request.model_ref,
                              observed_family=self.observed_family,
                              attestation=self.attestation, session_id="s-1", input_tokens=1000,
                              output_tokens=234, error_message="" if self.status is DispatchStatus.OK else "swap")


def test_gate_through_a_backend_stores_the_backend_and_counts_cli_stream(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    backend = FakeBackend()
    runs = mb.measure_model(db, "vibe:glm-5-3", reps=1, backend=backend, suites=set(mb.GATE_SUITES))
    assert len(runs) == 2 and all(r["status"] == "OK" for r in runs)
    request = backend.requests[0]
    assert request.model_ref == "vibe:glm-5-3" and request.read_only is True
    assert request.json_schema == mb.FINDINGS_SCHEMA and request.timeout_seconds == mb.DEFAULT_TIMEOUT_SECONDS
    assert not Path(request.cwd).exists()  # temporary directory cleaned up
    m = mb.measurements(db)["vibe:glm-5-3"]
    assert m["complete"] and m["find_accuracy"] == 1.0 and m["verify_accuracy"] == 1.0
    assert m["tokens_per_call"] == 1234.0
    assert "glm-5-3" not in mb.measurements(db)  # never stored under the bare agy slug


def test_gate_through_a_backend_requires_an_attested_run(db: Path) -> None:
    unattested = FakeBackend(attestation=AttestationLevel.REQUESTED_ONLY)
    out = mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", backend=unattested, family="glm")
    assert out["status"] == "ATTESTATION_FAILED"
    assert "vibe:glm-5-3" not in mb.measurements(db) or not mb.measurements(db)["vibe:glm-5-3"]["complete"]
    local = mb.run_suite(db, "ollama:mistral-small-3", "ledger", "find",
                         backend=FakeBackend(attestation=AttestationLevel.LOCAL), family="mistral")
    assert local["status"] == "OK"
    substituted = mb.run_suite(db, "codex:gpt-5-3", "ledger", "find",
                               backend=FakeBackend(status=DispatchStatus.MODEL_SUBSTITUTED))
    assert substituted["status"] == "ERROR" and "MODEL_SUBSTITUTED" in substituted["error"]


def test_gate_through_a_backend_rejects_a_substituted_or_unattested_identity(db: Path) -> None:
    swapped = mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", family="glm",
                           backend=FakeBackend(observed_line="gemini-4-hydrogen-high"))
    assert swapped["status"] == "ATTESTATION_FAILED" and "MODEL_SUBSTITUTED" in swapped["error"]
    assert "vibe:glm-5-3" not in mb.measurements(db) or not mb.measurements(db)["vibe:glm-5-3"]["complete"]
    for backend in (FakeBackend(observed_line=""), FakeBackend(observed_family="unknown")):
        out = mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", backend=backend, family="glm")
        assert out["status"] == "ATTESTATION_FAILED" and "ATTESTATION_FAILED" in out["error"]
        assert len(backend.requests) == 1  # an identity verdict is never retried


def test_gate_through_a_backend_rejects_a_family_its_hard_policy_denies(db: Path) -> None:
    """A known family the backend may not run proves nothing, and the wildcard is a policy token, not a family."""
    denied = FakeBackend(observed_family="gemini")
    out = mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", backend=denied, family="glm")
    assert out["status"] == "ATTESTATION_FAILED" and "hard policy" in out["error"]
    wildcard = FakeBackend(observed_family="*")
    out = mb.run_suite(db, "ollama:mistral-small-3", "ledger", "find", backend=wildcard, family="mistral")
    assert out["status"] == "ATTESTATION_FAILED" and "*" in out["error"]


def test_gate_through_a_backend_refuses_a_policy_denied_ref(db: Path) -> None:
    backend = FakeBackend()
    with pytest.raises(mb.BenchmarkError, match="may not be measured"):
        mb.run_suite(db, "vibe:gemini-4-hydrogen-high", "ledger", "find", backend=backend)
    assert backend.requests == []
    # A vibe model name is a user alias: without a discovery family the policy check fails closed.
    with pytest.raises(mb.BenchmarkError, match="may not be measured"):
        mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", backend=backend)
    with pytest.raises(mb.BenchmarkError, match="may not be measured"):
        mb.run_suite(db, "vibe:glm-5-3", "ledger", "find", backend=backend, family="")
    assert backend.requests == []


def test_measurements_key_agy_by_bare_slug_and_others_by_qualified_ref(db: Path) -> None:
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 1000)
    _measure(db, "glm-5-3", 1.0, 1.0, 2000, backend="vibe")
    keys = set(mb.measurements(db))
    assert {"gemini-4-neon-high", "vibe:glm-5-3"} <= keys
    assert "glm-5-3" not in keys
    assert mb.measurements(db)["vibe:glm-5-3"]["tokens_per_call"] == 2000.0


def test_plan_includes_other_backends_and_skips_reserve_and_excluded_rows(db: Path) -> None:
    _measure_all(db)
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3", quota_pool="Vibe"),
        ModelInfo(ref="vibe:deepseek-v4", provider_model_id="deepseek-v4", family="deepseek", line="deepseek-v4",
                  quota_pool="Vibe"),
        ModelInfo(ref="codex:gpt-5-3", provider_model_id="gpt-5.3", family="gpt", line="gpt-5-3", quota_pool="Codex"),
        ModelInfo(ref="ollama:mistral-small-3", provider_model_id="mistral-small:3", family="mistral",
                  line="mistral-small-3", quota_pool="Local"),
        eligibility=[
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
            EligibilityRow(ref="vibe:deepseek-v4", state=Eligibility.RESERVE,
                           reason=EligibilityReason.QUOTA_TOO_SMALL),
            EligibilityRow(ref="codex:gpt-5-3", state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_LOGGED_IN),
            EligibilityRow(ref="ollama:mistral-small-3", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
        ],
        quota=[("vibe", QuotaReading(pool="Vibe", percent_left=80.0)),
               ("codex", QuotaReading(pool="Codex", percent_left=80.0)),
               ("ollama", QuotaReading(pool="Local", percent_left=100.0))],
    ))
    for ref in ("vibe:glm-5-3", "vibe:deepseek-v4", "codex:gpt-5-3", "ollama:mistral-small-3"):
        _probe_ref(db, ref)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert sorted(t["model"] for t in plan["todo"]) == ["ollama:mistral-small-3", "vibe:glm-5-3"]
    assert "vibe:deepseek-v4" not in plan["eligible"]  # RESERVE is never measured
    assert "codex:gpt-5-3" not in plan["eligible"]     # EXCLUDED for another reason than UNMEASURED


def test_plan_caps_models_whose_backend_reports_no_quota(db: Path) -> None:
    _measure_all(db)
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        ModelInfo(ref="vibe:deepseek-v4", provider_model_id="deepseek-v4", family="deepseek", line="deepseek-v4"),
        eligibility=[
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
            EligibilityRow(ref="vibe:deepseek-v4", state=Eligibility.ACTIVE, reason=None),
        ],
    ))
    for ref in ("vibe:glm-5-3", "vibe:deepseek-v4"):
        _probe_ref(db, ref)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert len(plan["todo"]) == 1
    assert any(d["reason"] == "UNKNOWN_QUOTA" for d in plan["deferred"])


def test_plan_defers_a_backend_model_when_its_own_quota_is_low(db: Path) -> None:
    _measure_all(db)
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3", quota_pool="Vibe"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
        quota=[("vibe", QuotaReading(pool="Vibe", percent_left=10.0))],
    ))
    _probe_ref(db, "vibe:glm-5-3")
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert plan["todo"] == []
    assert {"model": "vibe:glm-5-3", "reason": "QUOTA_LOW", "remaining": 10.0} in plan["deferred"]


def test_plan_does_not_starve_a_backend_model_behind_a_known_quota_agy_model(db: Path) -> None:
    """The global cap and the unknown-quota cap are separate: a known-quota agy model must not use up the
    unknown-quota budget of a non-agy model (and vice versa)."""
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="gemini",
                  line="gemini-4-hydrogen", quota_pool="Gemini Models"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
        ],
    ))
    _probe_ref(db, "vibe:glm-5-3")
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    models = [t["model"] for t in plan["todo"]]
    assert "gemini-4-hydrogen-high" in models  # a known-quota agy model
    assert "vibe:glm-5-3" in models            # an unknown-quota model of another backend
    assert not any(d["model"] == "vibe:glm-5-3" for d in plan["deferred"])
    # The global cap still applies to every backend.
    capped = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=1)
    assert len(capped["todo"]) == 1
    assert all(d["reason"] == "MAX_MODELS_PER_RUN" for d in capped["deferred"])


def test_plan_skips_agy_models_the_discovery_snapshot_excludes(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="gemini",
                  line="gemini-4-hydrogen"),
        ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                  line="gemini-4-neon"),
        ModelInfo(ref="agy:gemini-4-neon-medium", provider_model_id="gemini-4-neon-medium", family="gemini",
                  line="gemini-4-neon"),
        eligibility=[
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.RESERVE,
                           reason=EligibilityReason.QUOTA_TOO_SMALL),
            EligibilityRow(ref="agy:gemini-4-neon-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.USER_POLICY),
            EligibilityRow(ref="agy:gemini-4-neon-medium", state=Eligibility.ACTIVE, reason=None),
        ],
    ))
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert plan["eligible"] == ["gemini-4-neon-medium"]  # RESERVE, USER_POLICY and unlisted models are skipped
    assert [t["model"] for t in plan["todo"]] == ["gemini-4-neon-medium"]


def test_plan_uses_the_agy_family_pool_for_claude_and_gpt_models(db: Path) -> None:
    cat.sync_catalog(db, listing="".join(f"{m}\t{m}\n" for m in MODELS + ["claude-opus-5-5-high"]))
    _probe(db, "claude-opus-5-5-high")
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:claude-opus-5-5-high", provider_model_id="claude-opus-5-5", family="claude",
                  line="claude-opus-5-5", quota_pool="Claude and GPT models"),
        eligibility=[EligibilityRow(ref="agy:claude-opus-5-5-high", state=Eligibility.ACTIVE, reason=None)],
        quota=[("agy", QuotaReading(pool="Claude and GPT models", percent_left=10.0))],
    ))
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    # The Gemini group is comfortable, but this model's own pool is not.
    assert {"model": "claude-opus-5-5-high", "reason": "QUOTA_LOW", "remaining": 10.0} in plan["deferred"]
    assert "claude-opus-5-5-high" not in [t["model"] for t in plan["todo"]]


def test_plan_gates_a_gemini_model_on_the_gemini_group_whatever_pool_the_snapshot_names(db: Path) -> None:
    """A Gemini model spends the shared Gemini group: a snapshot pool named after it must not bypass that gate."""
    model = ModelInfo(ref="agy:gemini-4-test-high", provider_model_id="gemini-4-test-high", family="gemini",
                      line="gemini-4-test", quota_pool="Gemini 4 Test")
    eligibility = [EligibilityRow(ref="agy:gemini-4-test-high", state=Eligibility.ACTIVE, reason=None)]
    discovery.save_snapshot(db, _snapshot(model, eligibility=eligibility))
    # The caller's live quota dict is the phase 1 source, so a snapshot without a reading of its own pool is fine.
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert [t["model"] for t in plan["todo"]] == ["gemini-4-test-high"]
    # And the Gemini group is the gate: a low group defers it even though its own pool is comfortable.
    discovery.save_snapshot(db, _snapshot(model, eligibility=eligibility,
                                          quota=[("agy", QuotaReading(pool="Gemini 4 Test", percent_left=90.0))]))
    low = mb.measurement_plan(db, quota={"Gemini Models": 20.0}, max_models=10)
    assert low["todo"] == []
    assert {"model": "gemini-4-test-high", "reason": "QUOTA_LOW", "remaining": 20.0} in low["deferred"]


def test_plan_prefers_the_live_quota_reading_for_agy_claude_and_gpt_models(db: Path) -> None:
    """The caller's live quota dict wins over the snapshot's older reading of the same pool."""
    cat.sync_catalog(db, listing="".join(f"{m}\t{m}\n" for m in MODELS + ["claude-opus-5-5-high"]))
    _probe(db, "claude-opus-5-5-high")
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:claude-opus-5-5-high", provider_model_id="claude-opus-5-5", family="claude",
                  line="claude-opus-5-5", quota_pool="Claude and GPT models"),
        eligibility=[EligibilityRow(ref="agy:claude-opus-5-5-high", state=Eligibility.ACTIVE, reason=None)],
        quota=[("agy", QuotaReading(pool="Claude and GPT models", percent_left=10.0))],
    ))
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0,
                                          "Claude and GPT models": 80.0}, max_models=10)
    assert [t["model"] for t in plan["todo"]] == ["claude-opus-5-5-high"]


def test_plan_without_a_discovery_snapshot_treats_agy_non_gemini_models_as_unknown_quota(db: Path) -> None:
    """agy's Claude and GPT models draw from their own pool; without a snapshot that pool is unknown, so they are
    never gated on the Gemini group (and the unknown-quota cap applies)."""
    cat.sync_catalog(db, listing="".join(f"{m}\t{m}\n" for m in MODELS + ["gemini-4-neon-low", "claude-opus-5-5-high",
                                                                        "gpt-5-3-high"]))
    for m in ("gemini-4-neon-low", "claude-opus-5-5-high", "gpt-5-3-high"):
        _probe(db, m)
    _measure_all(db)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 20.0}, max_models=10)
    assert [t["model"] for t in plan["todo"]] == ["claude-opus-5-5-high"]  # unknown quota, not the low Gemini group
    assert {"model": "gpt-5-3-high", "reason": "UNKNOWN_QUOTA"} in plan["deferred"]
    assert {"model": "gemini-4-neon-low", "reason": "QUOTA_LOW", "remaining": 20.0} in plan["deferred"]


# --- the median gate latency the ranking reads (ADR 0011 §9) -------------------------------------------

def _gate_run(db: Path, slug: str, latency: float) -> None:
    """One successful run of every gate suite, at ``latency`` seconds per call."""
    bench = mb.load_bench()
    for repo, kind in mb.bench_suites(bench):
        suite = f"{kind}:{repo}"
        if suite not in mb.GATE_SUITES:
            continue
        mb._store(db, {"run_id": f"B-{uuid.uuid4().hex}", "backend": "agy", "model_slug": slug,
                       "bench_version": mb.BENCH_VERSION, "bench_sha256": mb.suite_fingerprint(bench, repo, kind),
                       "suite": suite, "rep": 1, "status": "OK", "score": 1.0,
                       "metrics_json": json.dumps({"missed_real": 0}), "total_tokens": 1000,
                       "latency_seconds": latency, "conversation_id": None, "error": None,
                       "started_at": "t", "finished_at": "t"})


def test_the_median_gate_latency_is_measured_from_the_gate_calls(db: Path) -> None:
    """The ranking reads the median of the gate runs, so one slow call cannot move it the way it moves the mean."""
    _gate_run(db, "gemini-4-neon-high", 20.0)
    measured = mb.measurements(db)["gemini-4-neon-high"]
    assert measured["latency_median"] == 20.0
    # a newer gate run replaces the older one (GATE_REPS), so the median follows the newest calls
    _gate_run(db, "gemini-4-neon-high", 600.0)
    assert mb.measurements(db)["gemini-4-neon-high"]["latency_median"] == 600.0


def test_the_median_gate_latency_is_the_middle_of_the_gate_calls(db: Path) -> None:
    """With today's two-call gate the median is the midpoint of the two calls, not either one of them."""
    bench = mb.load_bench()
    for repo, kind in mb.bench_suites(bench):
        suite = f"{kind}:{repo}"
        if suite not in mb.GATE_SUITES:
            continue
        mb._store(db, {"run_id": f"B-{uuid.uuid4().hex}", "backend": "agy", "model_slug": "gemini-4-neon-high",
                       "bench_version": mb.BENCH_VERSION, "bench_sha256": mb.suite_fingerprint(bench, repo, kind),
                       "suite": suite, "rep": 1, "status": "OK", "score": 1.0,
                       "metrics_json": json.dumps({"missed_real": 0}), "total_tokens": 1000,
                       "latency_seconds": 20.0 if kind == "find" else 600.0, "conversation_id": None,
                       "error": None, "started_at": "t", "finished_at": "t"})

    measured = mb.measurements(db)["gemini-4-neon-high"]

    assert measured["latency_median"] == 310.0  # (20 + 600) / 2
    assert measured["complete"] is True


def test_a_model_without_a_gate_run_has_no_median_latency(db: Path) -> None:
    _measure(db, "gemini-4-neon-high", 1.0, 1.0, 1000, latency=42.0)
    assert mb.measurements(db)["gemini-4-neon-high"]["latency_median"] == 42.0
    assert "gemini-4-neon-medium" not in mb.measurements(db)


# --- a gate call is read-only too (2026-12-21) ---------------------------------------------------------

class _ReadOnlyRefusingBackend:
    """The smallest backend that answers ``Capabilities.read_only_mode = False`` to the measurement planner."""

    name = "claude"

    class capabilities:  # noqa: N801 - a stand-in for the dataclass, not a type of its own
        read_only_mode = False


def test_the_plan_skips_a_backend_that_cannot_run_a_read_only_dispatch(db: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """A gate call is read-only, so a backend that refuses one is deferred with READ_ONLY_UNSUPPORTED.

    ``claude`` was that backend when the rule was written and runs a read-only dispatch since ADR 0023 §2, so the
    refusing backend here is a stub: the rule reads the capability, never the name.
    """
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus", quota_pool="Claude"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3", quota_pool="Vibe"),
        eligibility=[EligibilityRow(ref="claude:opus", state=Eligibility.ACTIVE, reason=None),
                     EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
        quota=[("claude", QuotaReading(pool="Claude", percent_left=80.0)),
               ("vibe", QuotaReading(pool="Vibe", percent_left=80.0))],
    ))
    for ref in ("claude:opus", "vibe:glm-5-3"):
        _probe_ref(db, ref)
    refusing = _ReadOnlyRefusingBackend()
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: {"claude": refusing}.get(name))

    plan = mb.measurement_plan(db, quota={"Claude": 80.0, "Vibe": 80.0}, max_models=10)

    assert [item["model"] for item in plan["todo"]] == ["vibe:glm-5-3"]
    assert {"model": "claude:opus", "reason": "READ_ONLY_UNSUPPORTED"} in plan["deferred"]
    assert "claude:opus" not in plan["eligible"]


def test_the_plan_measures_a_claude_model_now_that_it_runs_read_only(db: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0023 §2: the claude models reach the two-call gate, so the measurement plan includes them."""
    from agi_maestro.backends.claude import ClaudeBackend

    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus", quota_pool="Claude"),
        eligibility=[EligibilityRow(ref="claude:opus", state=Eligibility.ACTIVE, reason=None)],
        quota=[("claude", QuotaReading(pool="Claude", percent_left=80.0))],
    ))
    _probe_ref(db, "claude:opus")
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: {"claude": ClaudeBackend(which=lambda n: None)}.get(name))

    plan = mb.measurement_plan(db, quota={"Claude": 80.0}, max_models=10)

    assert [item["model"] for item in plan["todo"]] == ["claude:opus"]
    assert plan["deferred"] == []

# --- the terminal's text form -------------------------------------------------------------------------

def test_the_measurements_command_says_that_no_measurement_is_required(
    db: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """ADR 0024: the table comes from `models setup` and the advisor's review, never from a gate call."""
    from agi_maestro import cli

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "measurements"])

    cli.main()

    text = capsys.readouterr().out
    assert "No model has been measured" in text
    assert "`agimaestro models setup`" in text
    assert not text.lstrip().startswith("{")


def test_the_measurements_command_prints_a_table(db: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    from agi_maestro import cli

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(mb, "measurements", lambda path: {
        "agy:gemini-4-hydrogen-high": {"complete": True, "find_accuracy": 0.9, "verify_accuracy": 0.8,
                                       "latency_median": 12.5, "tokens_per_call": 4500,
                                       "measured_at": "2026-12-20T10:00:00+00:00"}})
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "measurements"])

    cli.main()

    text = capsys.readouterr().out
    assert "agy:gemini-4-hydrogen-high" in text and "12.50 s" in text
    assert "measured" in text and "latency (median)" in text
